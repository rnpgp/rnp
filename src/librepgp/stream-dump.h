/*
 * Copyright (c) 2018, [Ribose Inc](https://www.ribose.com).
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

#ifndef STREAM_DUMP_H_
#define STREAM_DUMP_H_

#include <stdint.h>
#include <stdbool.h>
#include <sys/types.h>
#include <memory>
#include <map>
#include <string>
#include <vector>
#include <nlohmann/json.hpp>
#include "rnp.h"
#include "fingerprint.hpp"
#include "stream-def.h"
#include "stream-common.h"
#include "stream-parse.h"
#include "stream-packet.h"
#include "sig_subpacket.hpp"
#include "key_material.hpp"

namespace rnp {

/* Budget of the decompressed data which may be processed during the single dump
 * call. Shared between all dump layers, so nested decompression bombs cannot
 * exceed it (see issue with the fuzz_dump OOM). */
struct dump_budget_t {
    size_t left;
    bool   hit;
};

/* Mapping of confidential values to opaque tokens, shared by all (nested) dump
 * contexts so that the same key ID/fingerprint/grip gets the same token wherever
 * it occurs, without revealing the original value. */
struct confidential_mask_t {
    std::map<std::string, std::string> tokens;
    std::map<std::string, size_t>      next_ids;
};

class DumpContext {
  protected:
    bool   dump_mpi{};
    bool   dump_packets{};
    bool   dump_grips{};
    bool   strip_confidential{};
    size_t layers{};
    size_t stream_pkts{};
    size_t failures{};
    size_t dumped_pkts{};
    /* mask for confidential values, shared between all (nested) dump contexts */
    std::shared_ptr<confidential_mask_t> confidential_mask{};
    /* decryption of the encrypted packets: providers are used to obtain the session
     * key, raw PKESK/SKESK packets are collected while dumping and fed to the
     * decrypting source together with the encrypted packet which follows them */
    pgp_password_provider_t *pass_provider{};
    rnp::KeyProvider *       key_provider{};
    rnp_ctx_t *              rnpctx{};
    std::vector<uint8_t>     skey_pkts{};
    bool                     skey_overflow{};
    /* shared between all (nested) dump contexts */
    std::shared_ptr<dump_budget_t> zbudget{};
    pgp_source_t &                 src;

    virtual rnp_result_t dump_raw_packets() = 0;
    void                 copy_params(const DumpContext &ctx);
    bool                 get_aead_hdr(pgp_aead_hdr_t &hdr);
    /* Peek the AEAD packet header without consuming it. pkthdr is the header of
     * the AEAD packet, peeked earlier by the caller. */
    bool peek_aead_hdr(pgp_aead_hdr_t &hdr, const pgp_packet_hdr_t &pkthdr);
    bool skip_cleartext();
    /* Whether encrypted packets may be decrypted during the dump */
    bool decrypt_enabled() const;
    /* Decrypt a clear or protected secret key packet if possible: clear keys are
     * always parsed, protected keys only when decryption is enabled. Returns true
     * if the secret key fields are available. */
    bool decrypt_secret_key_pkt(pgp_key_pkt_t &key);
    /* Store the raw bytes of the PKESK/SKESK packet for the decryption of the
     * encrypted packet which follows it. No-op unless decryption is enabled and
     * the packet has a well-known length. */
    void stash_session_key_pkt(pgp_packet_hdr_t &hdr);
    /* Try to initialize the decrypting source for the encrypted packet at the current
     * position in src, using the collected session key packets. Both sources and the
     * buffer must be declared by the caller in handler, dsrc, esrc, buf order, so
     * that the decrypting source is destroyed first and the buffer outlives it.
     * Nothing is consumed from src, so on failure the caller may skip the packet
     * with stream_skip_packet(). */
    rnp_result_t init_decrypt_src(pgp_parse_handler_t &   handler,
                                  rnp::Source &           dsrc,
                                  rnp::Source &           esrc,
                                  const pgp_packet_hdr_t &hdr,
                                  std::vector<uint8_t> &  buf);
    /* Position the underlying source after the consumed encrypted packet, once
     * the decrypting source dsrc is fully processed. */
    void finish_decrypt_src(rnp::Source &dsrc, const pgp_packet_hdr_t &hdr);
    /* Return an opaque placeholder for a confidential value of the given kind (keyid,
     * fingerprint, grip). The same value always gets the same placeholder within the
     * dump, so occurrences of the same key can still be matched up. */
    std::string confidential_token(const char *kind, const uint8_t *data, size_t len);

  public:
    DumpContext(pgp_source_t &asrc)
        : confidential_mask(std::make_shared<confidential_mask_t>()),
          zbudget(std::make_shared<dump_budget_t>(
            dump_budget_t{MAXIMUM_DUMP_DECOMPRESSED_SIZE, false})),
          src(asrc){};
    virtual ~DumpContext(){};

    void
    set_dump_grips(bool value) noexcept
    {
        dump_grips = value;
    }

    void
    set_dump_mpi(bool value) noexcept
    {
        dump_mpi = value;
    }

    void
    set_dump_packets(bool value) noexcept
    {
        dump_packets = value;
    }

    void
    set_strip_confidential(bool value) noexcept
    {
        strip_confidential = value;
    }

    /* Enable decryption of the encrypted packets during the dump, obtaining session
     * keys via the given providers. All three parameters must be set, otherwise
     * decryption stays disabled. */
    void
    set_decrypt_params(pgp_password_provider_t *pass,
                       rnp::KeyProvider *       key,
                       rnp_ctx_t *              ctx) noexcept
    {
        pass_provider = pass;
        key_provider = key;
        rnpctx = ctx;
    }

    virtual rnp_result_t dump(bool raw_only = false) = 0;
};

class DumpContextDst : public DumpContext {
    pgp_dest_t dst{};

    class SubpacketDumper;
    class PacketDumper;

    void print_keyid(const std::string &name, const pgp::KeyID &keyid);
    void print_fp(const std::string &name, const pgp::Fingerprint &fp, bool size = true);
    void print_grip(const pgp::KeyGrip &grip);
    void print_userid(const std::string &name, const std::string &uid);
    void dump_signature_subpacket(const pgp::pkt::sigsub::Raw &subpkt);
    void dump_signature_subpackets(const pgp::pkt::Signature &sig, bool hashed);
    void dump_signature_pkt(const pgp::pkt::Signature &sig);
    rnp_result_t dump_signature();
    void         dump_key_material(const pgp::KeyMaterial *material);
    void         dump_secret_key_material(const pgp::KeyMaterial *material);
    rnp_result_t dump_key();
    rnp_result_t dump_userid();
    rnp_result_t dump_pk_session_key();
    rnp_result_t dump_sk_session_key();
    rnp_result_t dump_aead_encrypted(pgp_packet_hdr_t &hdr);
    rnp_result_t dump_encrypted(pgp_packet_hdr_t &hdr);
    /* Try to decrypt the encrypted packet and dump the decrypted packet sequence,
     * otherwise skip the contents of the packet. */
    rnp_result_t dump_decrypted(pgp_packet_hdr_t &hdr);
    /* Dump the decrypted contents of the encrypted packet after the successful
     * attempt in esrc, including the integrity check result. */
    rnp_result_t dump_decrypted_contents(rnp::Source &esrc);
    rnp_result_t dump_one_pass();
    rnp_result_t dump_compressed();
    rnp_result_t dump_literal();
    rnp_result_t dump_marker();
    rnp_result_t dump_raw_packets() override;

  public:
    DumpContextDst(pgp_source_t &asrc, pgp_dest_t &adst);
    ~DumpContextDst();

    rnp_result_t dump(bool raw_only = false) override;
};

class DumpContextJson : public DumpContext {
    nlohmann::ordered_json *json;

    class SubpacketDumper;
    class PacketDumper;

    bool add_keyid(nlohmann::ordered_json &obj, const char *name, const pgp::KeyID &keyid);
    bool add_fp(nlohmann::ordered_json &obj, const char *name, const pgp::Fingerprint &fp);
    bool add_grip(nlohmann::ordered_json &obj, const char *name, const pgp::KeyGrip &grip);
    bool add_userid_string(nlohmann::ordered_json &obj,
                           const char *            name,
                           const uint8_t *         data,
                           size_t                  len);
    bool dump_signature_subpacket(const pgp::pkt::sigsub::Raw &subpkt,
                                  nlohmann::ordered_json &     obj);
    nlohmann::ordered_json dump_signature_subpackets(const pgp::pkt::Signature &sig);
    rnp_result_t           dump_signature_pkt(const pgp::pkt::Signature &sig,
                                              nlohmann::ordered_json &   pkt);
    rnp_result_t           dump_signature(nlohmann::ordered_json &pkt);
    bool dump_key_material(const pgp::KeyMaterial *material, nlohmann::ordered_json &jso);
    bool dump_secret_key_material(const pgp::KeyMaterial *material,
                                  nlohmann::ordered_json &jso);
    rnp_result_t dump_key(nlohmann::ordered_json &pkt);
    rnp_result_t dump_user_id(nlohmann::ordered_json &pkt);
    rnp_result_t dump_pk_session_key(nlohmann::ordered_json &pkt);
    rnp_result_t dump_sk_session_key(nlohmann::ordered_json &pkt);
    rnp_result_t dump_encrypted(nlohmann::ordered_json &pkt, pgp_packet_hdr_t &hdr);
    rnp_result_t dump_aead_encrypted(nlohmann::ordered_json &pkt, pgp_packet_hdr_t &hdr);
    /* Try to decrypt the encrypted packet and dump the decrypted packet sequence,
     * otherwise skip the contents of the packet. */
    rnp_result_t dump_decrypted(nlohmann::ordered_json &pkt, pgp_packet_hdr_t &hdr);
    /* Dump the decrypted contents of the encrypted packet after the successful
     * attempt in esrc, including the integrity check result. */
    rnp_result_t dump_decrypted_contents(nlohmann::ordered_json &pkt, rnp::Source &esrc);
    rnp_result_t dump_one_pass(nlohmann::ordered_json &pkt);
    rnp_result_t dump_marker(nlohmann::ordered_json &pkt);
    rnp_result_t dump_compressed(nlohmann::ordered_json &pkt);
    rnp_result_t dump_literal(nlohmann::ordered_json &pkt);
    bool         dump_pkt_hdr(pgp_packet_hdr_t &hdr, nlohmann::ordered_json &pkt);
    rnp_result_t dump_raw_packets() override;

  public:
    DumpContextJson(pgp_source_t &asrc, nlohmann::ordered_json *ajson)
        : DumpContext(asrc), json(ajson){};

    rnp_result_t dump(bool raw_only = false) override;
};

} // namespace rnp

#endif
