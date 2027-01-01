/*
 * Copyright (c) 2019-2020, [Ribose Inc](https://www.ribose.com).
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

#ifndef STREAM_CTX_H_
#define STREAM_CTX_H_

#include <stdint.h>
#include <stdbool.h>
#include <sys/types.h>
#include "types.h"
#include "stream-def.h"
#include <string>
#include <list>
#include <vector>
#include <chrono>
#include "key.hpp"
#include "crypto/mem.h"
#include "crypto/secure_bytes.h"
#include "key-provider.h"
#include "pass-provider.h"
#include "sec_profile.hpp"

/* Explicit session key candidate for decryption */
typedef struct rnp_session_key_t {
    pgp_symm_alg_t    alg{PGP_SA_UNKNOWN};
    rnp::secure_bytes key;
} rnp_session_key_t;

/* signature info structure */
typedef struct rnp_signer_info_t {
    rnp::Key *     key{};
    pgp_hash_alg_t halg{};
    int64_t        sigcreate{};
    uint64_t       sigexpire{};
} rnp_signer_info_t;

typedef struct rnp_symmetric_pass_info_t {
    pgp_s2k_t      s2k{};
    pgp_symm_alg_t s2k_cipher{};

    rnp::secure_array<uint8_t, PGP_MAX_KEY_SIZE> key;
} rnp_symmetric_pass_info_t;

namespace rnp {
/* Upper bound on the number of threads taking part in a parallel public-key
 * operation: encrypting to multiple recipients and trying the secret keys
 * against a hidden recipient. */
constexpr size_t MAX_THREADS_CAP = 16;

/* Resolve the default thread count: the RNP_THREADS environment variable when it
 * holds a valid decimal number (0 and 1 mean serial execution), otherwise one
 * thread per available hardware core, capped at MAX_THREADS_CAP. */
size_t default_max_threads();

/* Normalize a configured thread count: 0 and 1 mean serial execution on the
 * calling thread, larger values are capped at MAX_THREADS_CAP. */
size_t normalize_max_threads(size_t requested);
} // namespace rnp

/** rnp operation context : contains configuration data about the currently ongoing operation.
 *
 *  Common fields which make sense for every operation:
 *  - overwrite : silently overwrite output file if exists
 *  - armor : except cleartext signing, which outputs text in clear and always armor signature,
 *    this controls whether output is armored (base64-encoded). For armor/dearmor operation it
 *    controls the direction of the conversion (true means enarmor, false - dearmor),
 *  - rng : random number generator
 *  - operation : current operation type
 *
 *  For operations with OpenPGP embedded data (i.e. encrypted data and attached signatures):
 *  - filename, filemtime : to specify information about the contents of literal data packet
 *  - zalg, zlevel : compression algorithm and level, zlevel = 0 to disable compression
 *
 *  For encryption operation (including encrypt-and-sign):
 *  - halg : hash algorithm used during key derivation for password-based encryption
 *  - ealg, aalg, abits : symmetric encryption algorithm and AEAD parameters if used
 *  - recipients : list of key ids used to encrypt data to
 *  - enable_pkesk_v6 (Only if defined: ENABLE_CRYPTO_REFRESH): if true and each recipient in
 * the  list of recipients has the capability, allows PKESKv6/SEIPDv2
 *  - enable_skesk_v6 : if true and AEAD cipher is chosen, creates SKESKv6/SEIPDv2
 *  - pref_pqc_enc_subkey (Only if defined: ENABLE_PQC): if true, prefers PQC subkey over
 * non-PQC subkey for encryption.
 *  - pref_pqc_sign_subkey (Only if defined: ENABLE_PQC): if true (default), prefers the
 * signer's ML-DSA-65+Ed25519 signing subkey over the classical one for encrypt-and-sign,
 * provided that all recipients signal support of post-quantum algorithms, i.e. have PQC
 * key material. See recipients_signal_pqc().
 *  - passwords : list of passwords used for password-based encryption
 *  - filename, filemtime, zalg, zlevel : see previous
 *  - pkeskv6_capable() : returns true if all keys support PKESKv6+SEIPDv2, false otherwise
 * (will use PKESKv3 + SEIPDv1)
 *  - derive_ealg() : derives the symmetric algorithm from the recipients' preferred
 * algorithms, unless it was explicitly set (ealg_explicit).
 *
 *  For signing of any kind (attached, detached, cleartext):
 *  - clearsign, detached : controls kind of the signed data. Both are mutually-exclusive.
 *    If both are false then attached signing is used.
 *  - sig_text : create canonical text document signatures (type 0x01) for attached and
 *    detached signatures.
 *  - timestamp : create timestamp signatures (type 0x40). The input source holds the
 *    signature being timestamped; it is embedded in a hashed Embedded Signature subpacket
 *    and the timestamp signature is hashed as a standalone signature (no document data is
 *    hashed), following the timestamp-signature construction used by the existing fixture.
 *  - halg : hash algorithm used to calculate signature(s)
 *  - signers : list of rnp_signer_info_t structures describing signing key and parameters
 *  - sigcreate, sigexpire : default signature(s) creation and expiration times
 *  - filename, filemtime, zalg, zlevel : only for attached signatures, see previous
 *
 *  For data decryption and/or verification there is not much of fields:
 *  - discard: discard the output data (i.e. just decrypt and/or verify signatures)
 *  - timestamp_only: only timestamp signatures (type 0x40) are accepted; used by
 *    self-contained timestamp signature verification, where no detached source is hashed.
 *
 *  Threading:
 *  - max_threads: upper bound on the number of threads (including the calling
 *    thread) used for parallel public-key operations: preparing the recipients'
 *    PKESK packets and trying candidate secret keys for a hidden recipient.
 *    Values of 0 and 1 run the work serially on the calling thread.
 *
 */

typedef struct rnp_ctx_t {
    std::string    filename;    /* name of the input file to store in literal data packet */
    int64_t        filemtime{}; /* file modification time to store in literal data packet */
    int64_t        sigcreate{}; /* signature creation time */
    uint64_t       sigexpire{}; /* signature expiration time */
    bool           clearsign{}; /* cleartext signature */
    bool           detached{};  /* detached signature */
    bool           sig_text{};  /* canonical text document signature */
    bool           timestamp{}; /* timestamp signature (type 0x40) creation */
    bool           timestamp_only{};    /* accept only timestamp signatures (type 0x40) */
    char           literal_format{'b'}; /* literal data packet format: 'b' or 'u' */
    pgp_hash_alg_t halg;                /* hash algorithm */
    pgp_symm_alg_t ealg;                /* encryption algorithm */
    int            zalg{};              /* compression algorithm used */
    int            zlevel{};            /* compression level */
    pgp_aead_alg_t aalg;                /* non-zero to use AEAD */
    int            abits;               /* AEAD chunk bits */
    bool           overwrite{};         /* allow to overwrite output file if exists */
    bool           armor{};             /* whether to use ASCII armor on output */
    bool           no_wrap{};           /* do not wrap source in literal data packet */
    bool           allow_unprotected{}; /* allow SED packets without integrity protection */
    bool           ealg_explicit{}; /* symmetric algorithm was explicitly set by the caller,
                                     * so it must not be derived from the recipients */
    uint64_t max_decompressed{MAXIMUM_DECOMPRESSED_SIZE}; /* decompressed data limit per
                                                               message, 0 = unlimited */
    bool authenticated_output{}; /* hold decrypted plaintext until the encryption layer's
                                   authentication is verified */
    bool     unwrap{};           /* process only the outermost OpenPGP stream layer */
    uint64_t max_auth_output{MAXIMUM_AUTHENTICATED_OUTPUT_SIZE}; /* held plaintext limit,
                                                                    0 = unlimited */
    /* Resource limits for verification and decryption (resource profile), 0 = unlimited */
    uint64_t max_input{MAXIMUM_INPUT_SIZE};           /* input bytes */
    uint64_t max_packets{MAXIMUM_PACKET_COUNT};       /* packets seen */
    uint64_t max_nesting{MAXIMUM_NESTING_LEVEL};      /* packet nesting depth */
    uint64_t max_signatures{MAXIMUM_SIGNATURE_COUNT}; /* signatures per message */
    uint64_t max_keys{MAXIMUM_KEY_COUNT};             /* distinct keys resolved */
    uint64_t max_time_ms{0};                          /* processing time budget in ms */
    size_t   max_threads{rnp::default_max_threads()}; /* max threads for parallel
                                                         public-key operations,
                                                         0/1 = serial */
    /* Resource accounting during the operation */
    uint64_t                              res_packets{};
    pgp::Fingerprints                     res_key_fps; /* distinct keys used so far */
    std::chrono::steady_clock::time_point res_deadline{};
    bool                                  res_has_deadline{false};
    rnp_result_t                          resource_error{}; /* set when a limit was hit */
    size_t s2k_tries{}; /* S2K derivations spent on the symmetric session keys of the
                         * operation so far, see MAX_S2K_TRIES */
#if defined(ENABLE_CRYPTO_REFRESH)
    bool enable_pkesk_v6{}; /* allows pkesk v6 if list of recipients is suitable */
    bool enable_skesk_v6{}; /* allows skesk v6 if chosen cipher is suitable */
#endif
#if defined(ENABLE_PQC)
    bool pref_pqc_enc_subkey{}; /* prefer to encrypt to PQC subkey */
    /* When all recipients signal support of post-quantum algorithms (i.e. have PQC key
     * material), prefer the signer's ML-DSA-65+Ed25519 signing subkey over the classical
     * one. It is the only MUST signing algorithm of RFC 9980, so this is guaranteed to
     * stay verifiable for an RFC 9980-conformant recipient. Set to false to opt out. */
    bool pref_pqc_sign_subkey{true};
#endif
    std::list<rnp::Key *>                recipients; /* recipients of the encrypted message */
    std::list<rnp_symmetric_pass_info_t> passwords;  /* passwords to encrypt message */
    std::list<rnp_signer_info_t>         signers;    /* keys to which sign message */
    std::vector<rnp_session_key_t> decrypt_session_keys; /* explicit session keys to try */
    pgp_symm_alg_t                 used_session_key_alg{PGP_SA_UNKNOWN};
    rnp::secure_bytes              used_session_key;   /* CEK used/generated by the op */
    rnp_external_signer_t          external_signer;    /* external signing callback */
    rnp_external_decryptor_t       external_decryptor; /* external decrypt callback */
    rnp::SecurityContext &         sec_ctx;            /* security context */
    rnp::KeyProvider &             key_provider;       /* Key provider */
    pgp_password_provider_t &      pass_provider;      /* Password provider */
    /* Policy findings collected during this operation (warn/deny subjects). */
    std::vector<rnp::SecurityFinding> security_findings;
    /* Operation-scoped rule overrides (for example the verify allow_unprotected
     * flag, compiled into an override rule so the same engine decides). */
    std::vector<rnp::SecurityRule> security_extra_rules;

    rnp_ctx_t(rnp::SecurityContext &   sctx,
              rnp::KeyProvider &       kprov,
              pgp_password_provider_t &pprov)
        : halg(DEFAULT_PGP_HASH_ALG), ealg(DEFAULT_PGP_SYMM_ALG), aalg(PGP_AEAD_NONE),
          abits(DEFAULT_AEAD_CHUNK_BITS), sec_ctx(sctx), key_provider(kprov),
          pass_provider(pprov){};

    rnp_ctx_t(const rnp_ctx_t &) = delete;
    rnp_ctx_t(rnp_ctx_t &&) = delete;

    rnp_ctx_t &operator=(const rnp_ctx_t &) = delete;
    rnp_ctx_t &operator=(rnp_ctx_t &&) = delete;

    rnp_result_t add_encryption_password(const std::string &password,
                                         pgp_hash_alg_t     halg,
                                         pgp_symm_alg_t     ealg,
                                         size_t             iterations = 0);

#if defined(ENABLE_CRYPTO_REFRESH)
    bool pkeskv6_capable(rnp::KeyProvider *key_provider);
#endif
    /* Whether the encrypted output will use SEIPD version 2 (AEADv2). Uses the
     * recipients/passwords and the enable_*_v6 flags populated on the context. */
    bool seipdv2_capable();
    /* Derive the symmetric algorithm from the recipients' preferred algorithms
     * (RFC 9580 Preferred AEAD Ciphersuites / Preferred Symmetric Algorithms
     * subpackets), keeping the strongest common preference which is not below
     * the current security floor. Does nothing if the resulting list is empty. */
    void derive_ealg();
#if defined(ENABLE_PQC)
    /* Check whether every recipient signals support of post-quantum algorithms,
     * i.e. whether its key (subkey) is a PQC one. A merely version 6 key only
     * indicates support of RFC 9580, not of RFC 9980 (PQC). */
    bool recipients_signal_pqc() const;
#endif
} rnp_ctx_t;

namespace rnp {
#if defined(ENABLE_PQC)
/* Shared helper for rnp_ctx_t::recipients_signal_pqc() and FFI requests. */
bool recipients_signal_pqc(const std::list<Key *> &recipients);
#endif
} // namespace rnp

#endif
