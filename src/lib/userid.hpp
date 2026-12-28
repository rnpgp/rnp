/*
 * Copyright (c) 2017-2025 [Ribose Inc](https://www.ribose.com).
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

#ifndef RNP_USERID_HPP_
#define RNP_USERID_HPP_

#include <vector>
#include "rawpacket.hpp"
#include "signature.hpp"
#include "librepgp/stream-packet.h"

namespace rnp {

struct KeyStoreCacheAccess;

/* userid, built on top of userid packet structure */
class UserID {
    friend struct KeyStoreCacheAccess;

  private:
    pgp::SigIDs sigs_; /* all signatures related to this userid */
  public:
    pgp_userid_pkt_t pkt;    /* User ID or User Attribute packet as it was loaded */
    RawPacket        rawpkt; /* Raw packet contents */
    std::string      str;    /* Human-readable representation of the userid */
    /* Projections derived from the key's signatures. They are updated through
     * the helpers below by Key::refresh_data()/refresh_revocations(), which
     * invalidates them whenever the key's signature set changes. */
    bool       valid; /* User ID is valid, i.e. has valid, non-expired self-signature */
    bool       revoked;
    Revocation revocation;

    UserID() : valid(false), revoked(false){};
    UserID(const pgp_userid_pkt_t &pkt);

    /** Reset all derived projections (validity and revocation state). */
    void reset_projections() noexcept;
    void set_valid(bool value) noexcept;
    /** Record a userid revocation and clear it again. */
    void set_revocation(const Revocation &rev);
    void clear_revocation() noexcept;

    size_t            sig_count() const;
    const pgp::SigID &get_sig(size_t idx) const;
    bool              has_sig(const pgp::SigID &id) const;
    void              add_sig(const pgp::SigID &sig, bool begin = false);
    void              replace_sig(const pgp::SigID &id, const pgp::SigID &newsig);
    bool              del_sig(const pgp::SigID &id);
    void              clear_sigs();

    /* No userid, i.e. direct-key signature */
    static const uint32_t None = (uint32_t) -1;
    /* look only for primary userids */
    static const uint32_t Primary = (uint32_t) -2;
    /* look for any uid, except UserID::None) */
    static const uint32_t Any = (uint32_t) -3;
};

/* Photo ID format constants — mirror RNP_PHOTO_FORMAT_* in rnp.h. */
enum class PhotoFormat : uint8_t { Unknown = 0, JPEG = 1, PNG = 2 };

/* Parse the body of a User Attribute packet (tag 17) and extract the first
 * image attribute subpacket's image bytes plus its detected format.
 *
 * Returns false if the body is malformed or does not contain an image
 * attribute. The format is detected from the image bytes' magic header
 * (FF D8 FF for JPEG, 89 50 4E 47 for PNG) rather than the header's
 * format byte, since real-world keys frequently leave the format byte
 * at 0 even when the data is a valid JPEG. Existing keys with an unknown
 * image format are still parsed and return PhotoFormat::Unknown. */
bool parse_photo_attribute(const std::vector<uint8_t> &uid,
                           std::vector<uint8_t> &      image,
                           PhotoFormat &               format);

/* Build the body of a User Attribute packet (tag 17) containing a single
 * Image Attribute subpacket (type 1) for the given image bytes, in the
 * GnuPG-compatible wire format: a 16-octet image header (2-octet
 * little-endian header length, version 1, encoding, 12 reserved zero
 * octets) followed by the image bytes. The encoding is detected from the
 * image bytes' magic header (JPEG: 1, PNG: 2). PNG encoding 2 is a GnuPG
 * extension; RFC 9580 Table 15 defines only 0 (Reserved) and 1 (JPEG).
 *
 * Returns false if the image is empty or its format is not JPEG or PNG. */
bool build_photo_attribute(const std::vector<uint8_t> &image, std::vector<uint8_t> &uid);

} // namespace rnp

#endif
