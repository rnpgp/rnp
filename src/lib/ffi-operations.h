/*-
 * Copyright (c) 2026, Ribose Inc.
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

#ifndef RNP_FFI_OPERATIONS_H_
#define RNP_FFI_OPERATIONS_H_

#include <rnp/rnp.h>
#include <stddef.h>
#include <stdint.h>
#include <list>
#include <string>
#include <utility>
#include <vector>
#include "types.h"
#include "defaults.h"
#include "crypto/secure_bytes.h"
#include "key.hpp"
#include "keygen.hpp"
#include "sec_profile.hpp"
#include "operation_receipt.hpp"
#include "rekey/rnp_key_store.h"
#include <librepgp/stream-ctx.h>

/* This header defines the typed request and result values used by the FFI
 * operation families, together with an explicit lifecycle state for each
 * operation handle.
 *
 * Request values hold configuration only (already validated by the C API
 * entry points when the argument is supplied). Result values hold data
 * produced by execute() or by an import/export call. The opaque C handles
 * in this header are thin adapters over these values so that exported
 * symbols, error codes, validation timing, ownership rules and observable
 * behaviour stay unchanged.
 *
 * Execute-time validation and defaulting have one location per family:
 *  - SignRequest::prepare() and EncryptRequest::prepare() (signing and
 *    encrypt-and-sign; both use the shared signer resolution helper),
 *  - VerifyRequest::apply() and VerifyRequest::set_flags() (verification and
 *    decryption),
 *  - KeygenRequest plus rnp::KeygenParams::generate()/validate() (key
 *    generation; the FFI layer adds no duplicate validation),
 *  - the request factory functions below for key load/save/import/export.
 */

/* Key type selector used by key store loading and saving. */
typedef enum key_type_t {
    KEY_TYPE_NONE,
    KEY_TYPE_PUBLIC,
    KEY_TYPE_SECRET,
    KEY_TYPE_ANY
} key_type_t;

/* Request value for a single signature of a sign or encrypt-and-sign
 * operation. The opaque C handle points into a request list node, so the
 * address stays valid for the lifetime of the operation. */
struct rnp_op_sign_signature_st {
    rnp_ffi_t      ffi{};
    rnp::Key *     key{};
    pgp_hash_alg_t halg{PGP_HASH_UNKNOWN};
    int64_t        sigcreate{0};
    uint64_t       sigexpire{0};
    bool           hash_set{false};
    bool           create_set{false};
    bool           expiry_set{false};
};

typedef std::list<rnp_op_sign_signature_st> rnp_op_sign_signatures_t;

/* Result value for a single signature produced by verification/decryption. */
struct rnp_op_verify_signature_st {
    rnp_ffi_t                         ffi{};
    rnp_result_t                      verify_status{RNP_SUCCESS};
    rnp::SigValidity                  validity;
    pgp::pkt::Signature               sig_pkt{};
    std::vector<rnp::SecurityFinding> findings;
};

struct rnp_recipient_handle_st {
    rnp_ffi_t        ffi;
    pgp::KeyID       keyid{};
    pgp_pubkey_alg_t palg;

    rnp_recipient_handle_st() : ffi(NULL), palg(PGP_PKA_NOTHING)
    {
    }
};

struct rnp_symenc_handle_st {
    rnp_ffi_t           ffi;
    pgp_symm_alg_t      alg{};
    pgp_hash_alg_t      halg{};
    pgp_s2k_specifier_t s2k_type{};
    uint32_t            iterations;
    pgp_aead_alg_t      aalg{};

    rnp_symenc_handle_st() : ffi(NULL), iterations(0)
    {
    }
};

namespace rnp {
namespace ffi {

/** Extract a set bit from flags, returning whether it was present. */
inline bool
extract_flag(uint32_t &flags, uint32_t flag)
{
    bool res = flags & flag;
    flags &= ~flag;
    return res;
}

/** Explicit lifecycle state shared by the FFI operation handles. */
enum class OpState {
    /** Request configuration is open; execute() has not started. */
    Created,
    /** execute() is currently running. */
    Executing,
    /** execute() has returned; result values are available. */
    Executed,
};

/** Reusable typed request/result holder with guarded state transitions.
 *
 *  Handles embed this type and expose narrow transition helpers that map
 *  invalid transitions to the same result codes the C API has always
 *  returned. Request and result values are stored separately so that
 *  configuration never doubles as result storage.
 */
template <class RequestT, class ResultT> class Operation {
  public:
    typedef RequestT Request;
    typedef ResultT  Result;

    Operation() : request_(), result_(), state_(OpState::Created)
    {
    }

    explicit Operation(RequestT &&request)
        : request_(std::move(request)), result_(), state_(OpState::Created)
    {
    }

    Operation(const Operation &) = delete;
    Operation &operator=(const Operation &) = delete;

    Request &
    request() noexcept
    {
        return request_;
    }
    const Request &
    request() const noexcept
    {
        return request_;
    }
    Result &
    result() noexcept
    {
        return result_;
    }
    const Result &
    result() const noexcept
    {
        return result_;
    }

    OpState
    state() const noexcept
    {
        return state_;
    }
    bool
    created() const noexcept
    {
        return state_ == OpState::Created;
    }
    bool
    executing() const noexcept
    {
        return state_ == OpState::Executing;
    }
    bool
    executed() const noexcept
    {
        return state_ == OpState::Executed;
    }

    /** Guarded Created -> Executing transition. */
    bool
    begin_execution() noexcept
    {
        if (state_ != OpState::Created) {
            return false;
        }
        state_ = OpState::Executing;
        return true;
    }

    /** Guarded re-execution transition (Created or Executed -> Executing). */
    bool
    begin_reexecution() noexcept
    {
        if (state_ == OpState::Executing) {
            return false;
        }
        state_ = OpState::Executing;
        return true;
    }

    /** Executing -> Executed transition. */
    void
    end_execution() noexcept
    {
        state_ = OpState::Executed;
    }

    /** Executing -> Created transition after validation rejects execution. */
    void
    abort_execution() noexcept
    {
        state_ = OpState::Created;
    }

  private:
    RequestT request_;
    ResultT  result_;
    OpState  state_;
};

/** Guarded transition helper for operations that consume input/output once.
 *
 *  Once the engine has started, both streams are cleared and the operation
 *  becomes Executed. A repeated execute() reports RNP_ERROR_NULL_POINTER,
 *  which is the result the C API returned before the streams were cleared.
 */
template <class RequestT, class ResultT>
class StreamOperation : public Operation<RequestT, ResultT> {
  public:
    rnp_result_t
    begin_stream_execution() noexcept
    {
        if (!this->created() || !input || !output) {
            return RNP_ERROR_NULL_POINTER;
        }
        this->begin_execution();
        return RNP_SUCCESS;
    }

    void
    end_stream_execution() noexcept
    {
        input = nullptr;
        output = nullptr;
        this->end_execution();
    }

    rnp_input_t  input{nullptr};
    rnp_output_t output{nullptr};
};

/** Output/signature configuration shared by signing and encrypt-and-sign. */
struct SignConfig {
    std::string    filename;
    int64_t        filemtime{0};
    int64_t        sigcreate{0};
    uint64_t       sigexpire{0};
    pgp_hash_alg_t halg{DEFAULT_PGP_HASH_ALG};
    int            zalg{0};
    int            zlevel{0};
    bool           armor{false};
    bool           no_wrap{false};
    bool           sig_text{false};
    char           literal_format{'b'};

    void
    set_armor(bool value) noexcept
    {
        armor = value;
    }
    void
    set_text(bool value) noexcept
    {
        sig_text = value;
        literal_format = value ? 'u' : 'b';
    }
    void
    set_compression(pgp_compression_type_t alg, int level) noexcept
    {
        zalg = (int) alg;
        zlevel = level;
    }
    void
    set_hash(pgp_hash_alg_t value) noexcept
    {
        halg = value;
    }
    void
    set_creation_time(uint32_t value) noexcept
    {
        sigcreate = value;
    }
    void
    set_expiration_time(uint32_t value) noexcept
    {
        sigexpire = value;
    }
    void
    set_file_name(const char *value)
    {
        filename = value ? value : "";
    }
    void
    set_file_mtime(uint32_t value) noexcept
    {
        filemtime = value;
    }
    /** Decode and validate operation flags; this is the single flag
     *  decoding location for signing output configuration. */
    rnp_result_t set_flags(rnp_ffi_t ffi, uint32_t flags);
    /** Copy the finalized configuration into the engine context. */
    void apply(rnp_ctx_t &ctx) const noexcept;
};

/** Typed request for signing operations. */
struct SignRequest {
    SignConfig config;
    bool       clearsign{false};
    bool       detached{false};
    bool       receipt_enabled{false};
    /* timestamp signature mode (type 0x40, timestamp-signature construction): the input
     * source holds the signature being timestamped, not data to sign. */
    bool                                timestamp{false};
    std::list<rnp_op_sign_signature_st> signers;

    /** Validate and default the request in place and populate the engine
     *  context, including the resolved signer list. This is the single
     *  validation/defaulting location for signing execution. */
    rnp_result_t prepare(rnp_ffi_t ffi, rnp_ctx_t &ctx);
    /** Copy the finalized request fields into the engine context. */
    void apply(rnp_ctx_t &ctx) const noexcept;
};

/** Typed result for signing operations. */
struct SignResult {
    OperationReceipt receipt;
    Digest           input_digest;
    Digest           output_digest;
};

/** Typed request for encryption (and encrypt-and-sign) operations. */
struct EncryptRequest {
    SignConfig     config;
    bool           receipt_enabled{false};
    pgp_symm_alg_t ealg{DEFAULT_PGP_SYMM_ALG};
    bool           ealg_explicit{false};
    pgp_aead_alg_t aalg{PGP_AEAD_NONE};
    int            abits{DEFAULT_AEAD_CHUNK_BITS};
#if defined(ENABLE_CRYPTO_REFRESH)
    bool enable_pkesk_v6{false};
    bool enable_skesk_v6{false};
#endif
#if defined(ENABLE_PQC)
    bool pref_pqc_enc_subkey{false};
    bool pref_pqc_sign_subkey{true};
#endif
    std::list<rnp::Key *>                recipients;
    std::list<rnp_symmetric_pass_info_t> passwords;
    std::list<rnp_op_sign_signature_st>  signers;

    /** Add one password-based encryption entry. Parameters are derived at
     *  the same point as before (when the caller adds the password). */
    rnp_result_t add_password(rnp_ffi_t          ffi,
                              const std::string &password,
                              pgp_hash_alg_t     halg,
                              pgp_symm_alg_t     symm_alg,
                              size_t             iterations = 0);
    /** Validate and default request values and populate the engine context.
     *  This is the single validation/defaulting location for encryption
     *  execution. */
    rnp_result_t prepare(rnp_ffi_t ffi, rnp_ctx_t &ctx);
    /** Copy the finalized request fields into the engine context. */
    void apply(rnp_ctx_t &ctx) const noexcept;
#if defined(ENABLE_PQC)
    /** Whether add_signature should prefer a PQC signing subkey. */
    bool prefers_pqc_signing_subkey() const;
#endif
};

/** Typed result for encryption operations. */
struct EncryptResult {
    pgp_symm_alg_t    session_key_alg{PGP_SA_UNKNOWN};
    rnp::secure_bytes session_key;
    OperationReceipt  receipt;
    Digest            input_digest;
    Digest            output_digest;

    void
    set_session_key(pgp_symm_alg_t alg, rnp::secure_bytes &key) noexcept
    {
        session_key_alg = alg;
        session_key.swap(key);
    }
    void
    clear_session_key() noexcept
    {
        session_key_alg = PGP_SA_UNKNOWN;
        rnp::secure_bytes empty;
        session_key.swap(empty);
    }
};

/** Typed request for verification and decryption operations. */
struct VerifyRequest {
    bool detached{false};
    bool receipt_enabled{false};
    /* self-contained timestamp signature verification (type 0x40): no detached source
     * is read and only timestamp signatures are accepted. */
    bool                           timestamp{false};
    bool                           ignore_sigs{false};
    bool                           require_all_sigs{false};
    bool                           allow_hidden{false};
    bool                           allow_unprotected{false};
    bool                           authenticated_output{false};
    bool                           unwrap{false};
    uint64_t                       max_decompressed{MAXIMUM_DECOMPRESSED_SIZE};
    uint64_t                       max_auth_output{MAXIMUM_AUTHENTICATED_OUTPUT_SIZE};
    uint64_t                       max_input{MAXIMUM_INPUT_SIZE};
    uint64_t                       max_packets{MAXIMUM_PACKET_COUNT};
    uint64_t                       max_nesting{MAXIMUM_NESTING_LEVEL};
    uint64_t                       max_signatures{MAXIMUM_SIGNATURE_COUNT};
    uint64_t                       max_keys{MAXIMUM_KEY_COUNT};
    uint64_t                       max_time_ms{0};
    std::vector<rnp_session_key_t> session_keys;
    std::string                    receipt_operation;

    /** Decode and validate rnp_op_verify_set_flags() bits. */
    rnp_result_t set_flags(rnp_ffi_t ffi, uint32_t flags);
    /** Transfer the finalized request into the engine context. */
    void apply(rnp_ctx_t &ctx) const;
};

/** Typed result for verification and decryption operations. */
struct VerifyResult {
    std::vector<rnp_op_verify_signature_st> signatures;
    pgp_literal_hdr_t                       lithdr{};
    bool                                    encrypted{false};
    bool                                    mdc{false};
    bool                                    validated{false};
    pgp_aead_alg_t                          aead{};
    pgp_symm_alg_t                          salg{};
    std::vector<rnp_recipient_handle_st>    recipients;
    rnp_recipient_handle_t                  used_recipient{};
    std::vector<rnp_symenc_handle_st>       symencs;
    rnp_symenc_handle_t                     used_symenc{};
    size_t                                  encrypted_layers{0};
    pgp_symm_alg_t                          session_key_alg{PGP_SA_UNKNOWN};
    rnp::secure_bytes                       session_key;
    std::vector<rnp::SecurityFinding>       findings;
    rnp_result_t                            status{RNP_SUCCESS};
    OperationReceipt                        receipt;
    Digest                                  input_digest;
    Digest                                  output_digest;
    Digest                                  source_digest;

    VerifyResult() = default;
    VerifyResult(const VerifyResult &) = delete;
    VerifyResult &operator=(const VerifyResult &) = delete;
    ~VerifyResult();

    void
    set_session_key(pgp_symm_alg_t alg, rnp::secure_bytes &key) noexcept
    {
        session_key_alg = alg;
        session_key.swap(key);
    }
    void
    clear_session_key() noexcept
    {
        session_key_alg = PGP_SA_UNKNOWN;
        rnp::secure_bytes empty;
        session_key.swap(empty);
    }
};

/** Typed request for the one-shot rnp_decrypt() entry point. */
struct DecryptRequest {
    rnp_input_t  input{nullptr};
    rnp_output_t output{nullptr};

    /** Build the verification request used by rnp_decrypt(). Invalid
     *  signatures are ignored, matching the historical rnp_decrypt()
     *  behaviour. */
    VerifyRequest verify_request() const noexcept;
};

/** Typed result for the one-shot rnp_decrypt() entry point. */
struct DecryptResult {
    rnp_result_t status{RNP_SUCCESS};
};

/** Typed request for key generation operations. */
struct KeygenRequest {
    bool primary{false};
    /* Set by the deprecated rnp_op_generate_set_request_password(true); makes execution
     * fail rather than silently generating an unprotected key. */
    bool request_password{false};
    bool has_password{false};
    /* NUL-terminated explicit protection password; wiped with the request. */
    rnp::secure_vector<char>    password;
    rnp::KeygenParams           keygen;
    rnp_key_protection_params_t protection{};
    rnp::CertParams             cert;
    rnp::BindingParams          binding;

    KeygenRequest(pgp_pubkey_alg_t alg, rnp::SecurityContext &ctx, bool primary_key)
        : primary(primary_key), keygen(alg, ctx)
    {
        if (primary) {
            cert.flags = default_key_flags(alg, false);
            cert.key_expiration = DEFAULT_KEY_EXPIRATION;
        } else {
            binding.flags = default_key_flags(alg, true);
            binding.key_expiration = DEFAULT_KEY_EXPIRATION;
        }
    }

    static pgp_key_flags_t default_key_flags(pgp_pubkey_alg_t alg, bool subkey);
};

/** Typed result for key generation operations. */
struct KeygenResult {
    rnp::Key *gen_sec{nullptr};
    rnp::Key *gen_pub{nullptr};

    bool
    has_key(bool psk) const noexcept
    {
        return gen_sec && (gen_pub || psk);
    }
    void
    reset() noexcept
    {
        gen_sec = nullptr;
        gen_pub = nullptr;
    }
};

/** Typed request for rnp_load_keys(). */
struct LoadKeysRequest {
    rnp::KeyFormat format{rnp::KeyFormat::Unknown};
    key_type_t     key_type{KEY_TYPE_NONE};
    bool           permissive{false};
    bool           no_cache{false};
    bool           rebuild_cache{false};
};

/** Typed request for rnp_save_keys(). */
struct SaveKeysRequest {
    rnp::KeyFormat format{rnp::KeyFormat::Unknown};
    key_type_t     key_type{KEY_TYPE_NONE};
};

/** Typed request for rnp_import_keys(). */
struct ImportKeysRequest {
    bool public_keys{false};
    bool secret_keys{false};
    bool permissive{false};
    bool single{false};
    bool base64{false};
};

/** Typed result for rnp_import_keys(). */
struct ImportKeysResult {
    struct KeyStatus {
        const rnp::Key *        key{nullptr};
        pgp_key_import_status_t pub{PGP_KEY_IMPORT_STATUS_UNKNOWN};
        pgp_key_import_status_t sec{PGP_KEY_IMPORT_STATUS_UNKNOWN};
    };

    std::vector<KeyStatus>             keys;
    std::vector<pgp_key_parse_error_t> errors;

    void
    add(const rnp::Key *        keysrc,
        pgp_key_import_status_t pubstatus,
        pgp_key_import_status_t secstatus)
    {
        keys.emplace_back();
        keys.back().key = keysrc;
        keys.back().pub = pubstatus;
        keys.back().sec = secstatus;
    }
};

/** Typed request for rnp_import_signatures(). */
struct ImportSignaturesRequest {
    /* No flags are currently defined for signature import. */
};

/** Typed result for rnp_import_signatures(). */
struct ImportSignaturesResult {
    struct SigStatus {
        const rnp::Key *        signer{nullptr};
        pgp_sig_import_status_t pub{PGP_SIG_IMPORT_STATUS_UNKNOWN};
        pgp_sig_import_status_t sec{PGP_SIG_IMPORT_STATUS_UNKNOWN};
    };

    std::vector<SigStatus> sigs;

    void
    add(const rnp::Key *        signer,
        pgp_sig_import_status_t pubstatus,
        pgp_sig_import_status_t secstatus)
    {
        sigs.emplace_back();
        sigs.back().signer = signer;
        sigs.back().pub = pubstatus;
        sigs.back().sec = secstatus;
    }
};

/** Typed request for rnp_key_export(). */
struct ExportKeyRequest {
    bool     armored{false};
    bool     public_key{false};
    bool     secret_key{false};
    bool     subkeys{false};
    bool     public_primary{false};
    uint32_t unknown_flags{0};

    /** Reject flag bits which are not recognized by the export. Called after
     *  the key lookup to keep the historical validation order. */
    rnp_result_t validate_remaining(rnp_ffi_t ffi) const;
};

/** Typed request for rnp_signature_export(). */
struct ExportSignatureRequest {
    bool armored{false};
};

/** Typed request for rnp_key_export_autocrypt(). */
struct ExportAutocryptRequest {
    bool base64{false};
};

/** Typed request for rnp_key_export_revocation(). */
struct ExportRevocationRequest {
    bool armored{false};
};

/** Key store format helpers shared with rnp_ffi_create(). */
bool parse_ks_format(rnp::KeyFormat *key_store_format,
                     const char *    format,
                     bool            is_pub,
                     bool            allow_combined = false);
bool ks_format_supported(rnp::KeyFormat format);

/** Extract key-type bits from flags (clearing them from flags). */
key_type_t flags_to_key_type(uint32_t *flags);

/** Request factories: single validation/defaulting locations for the
 *  import/export entry points. */
rnp_result_t load_keys_request(rnp_ffi_t        ffi,
                               const char *     format,
                               uint32_t         flags,
                               LoadKeysRequest &request);
rnp_result_t save_keys_request(rnp_ffi_t        ffi,
                               const char *     format,
                               uint32_t         flags,
                               SaveKeysRequest &request);
rnp_result_t import_keys_request(rnp_ffi_t ffi, uint32_t flags, ImportKeysRequest &request);
rnp_result_t import_signatures_request(rnp_ffi_t                ffi,
                                       uint32_t                 flags,
                                       ImportSignaturesRequest &request);
rnp_result_t export_key_request(rnp_ffi_t ffi, uint32_t flags, ExportKeyRequest &request);
rnp_result_t export_signature_request(rnp_ffi_t               ffi,
                                      uint32_t                flags,
                                      ExportSignatureRequest &request);
rnp_result_t export_autocrypt_request(rnp_ffi_t               ffi,
                                      uint32_t                flags,
                                      ExportAutocryptRequest &request);
rnp_result_t export_revocation_request(rnp_ffi_t                ffi,
                                       uint32_t                 flags,
                                       ExportRevocationRequest &request);

/** Execute a one-shot decryption request. Implemented alongside the
 *  verification adapter because it shares the verification engine. */
rnp_result_t decrypt_once(rnp_ffi_t ffi, const DecryptRequest &request, DecryptResult &result);

} // namespace ffi
} // namespace rnp

/** Signing operation handle: request/result/state plus borrowed streams. */
struct rnp_op_sign_st
    : rnp::ffi::StreamOperation<rnp::ffi::SignRequest, rnp::ffi::SignResult> {
    rnp_ffi_t ffi;

    rnp_op_sign_st(rnp_ffi_t affi, rnp_input_t in, rnp_output_t out) : ffi(affi)
    {
        input = in;
        output = out;
    }
};

/** Encryption operation handle: request/result/state plus borrowed streams. */
struct rnp_op_encrypt_st
    : rnp::ffi::StreamOperation<rnp::ffi::EncryptRequest, rnp::ffi::EncryptResult> {
    rnp_ffi_t ffi;

    rnp_op_encrypt_st(rnp_ffi_t affi, rnp_input_t in, rnp_output_t out) : ffi(affi)
    {
        input = in;
        output = out;
    }
};

struct rnp_decryption_kp_param_t;

/** Verification/decryption operation handle. */
struct rnp_op_verify_st
    : rnp::ffi::Operation<rnp::ffi::VerifyRequest, rnp::ffi::VerifyResult> {
    rnp_ffi_t    ffi;
    rnp_input_t  input;
    rnp_input_t  detached_input{};
    rnp_output_t output{};
    /* Active receipt stream wrappers, used by the parse callbacks. */
    rnp::DigestSource *digest_source{};
    rnp::DigestDest *  digest_dest{};
    /* Key provider state of the running verification/decryption. */
    rnp_decryption_kp_param_t *decrypt_kparam{};

    /* Constructor for attached signature verification. */
    rnp_op_verify_st(rnp_ffi_t affi, rnp_input_t in, rnp_output_t out)
        : ffi(affi), input(in), output(out)
    {
    }
    /* Constructor for detached signature verification. */
    rnp_op_verify_st(rnp_ffi_t affi, rnp_input_t data, rnp_input_t signature)
        : ffi(affi), input(signature), detached_input(data)
    {
        request().detached = true;
    }

    /** Guarded execute transition. Verification keeps its result queryable
     *  in every state; re-execution from Executed is permitted so that the
     *  source engine returns the same post-consumption error as before. */
    rnp_result_t
    begin_verify_execution() noexcept
    {
        if (!begin_reexecution()) {
            return RNP_ERROR_BAD_STATE;
        }
        return RNP_SUCCESS;
    }
};

/** Key generation operation handle. */
struct rnp_op_generate_st
    : rnp::ffi::Operation<rnp::ffi::KeygenRequest, rnp::ffi::KeygenResult> {
    rnp_ffi_t ffi{};
    /* Borrowed primary key pointers for subkey generation. */
    rnp::Key *primary_sec{nullptr};
    rnp::Key *primary_pub{nullptr};

    rnp_op_generate_st(rnp_ffi_t affi, pgp_pubkey_alg_t alg);
    rnp_op_generate_st(rnp_ffi_t affi, pgp_pubkey_alg_t alg, rnp_key_handle_t primary);

    /** Guarded execute transition. Key generation may be repeated and each
     *  successful execution replaces the result values. */
    rnp_result_t
    begin_generate_execution() noexcept
    {
        if (!ffi) {
            return RNP_ERROR_NULL_POINTER;
        }
        if (!begin_reexecution()) {
            return RNP_ERROR_BAD_STATE;
        }
        return RNP_SUCCESS;
    }

    /** Guarded result access for rnp_op_generate_get_key(). */
    rnp_result_t
    guard_get_key(bool psk) const noexcept
    {
        if (!result().has_key(psk)) {
            return RNP_ERROR_BAD_PARAMETERS;
        }
        return RNP_SUCCESS;
    }
};

#endif
