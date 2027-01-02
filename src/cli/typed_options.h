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

#ifndef RNP_CLI_TYPED_OPTIONS_H_
#define RNP_CLI_TYPED_OPTIONS_H_

#include <string>
#include <vector>

#include "defaults.h"

namespace cli {

/* Small optional value wrapper used instead of sentinel values, keeping
 * "not specified" distinct from an explicitly supplied empty value. */
template <typename T> class Optional {
  public:
    Optional() = default;
    explicit Optional(const T &value) : present_(true), value_(value){};

    Optional &
    operator=(const T &value)
    {
        present_ = true;
        value_ = value;
        return *this;
    }

    bool
    present() const
    {
        return present_;
    }

    const T &
    value() const
    {
        return value_;
    }

    T &
    value()
    {
        return value_;
    }

    const T &
    operator*() const
    {
        return value_;
    }

    const T *
    operator->() const
    {
        return &value_;
    }

    void
    reset()
    {
        present_ = false;
        value_ = T();
    }

  private:
    bool present_ = false;
    T    value_ = T();
};

/* Keyring location and format settings shared by rnp and rnpkeys. */
struct KeystoreConfig {
    Optional<std::string> homedir;
    Optional<std::string> format;
    Optional<std::string> keyfile;
    bool                  disabled = false;
    bool                  no_empty_notice = false;
};

/* Password source and retry settings shared by rnp and rnpkeys. */
struct PasswordSource {
    Optional<std::string> literal;
    Optional<int>         fd;
    Optional<int>         count;
    int                   max_tries = MAX_PASSWORD_ATTEMPTS;
    bool                  has_max_tries = false;
    bool                  unlimited_tries = false;
};

/* Order-preserving repeatable key selectors. */
struct RecipientList {
    std::vector<std::string> items;

    void
    add(const std::string &value)
    {
        items.push_back(value);
    }
    bool
    empty() const
    {
        return items.empty();
    }
};

struct SignerList {
    std::vector<std::string> items;

    void
    add(const std::string &value)
    {
        items.push_back(value);
    }
    bool
    empty() const
    {
        return items.empty();
    }
};

struct UserIDList {
    std::vector<std::string> items;

    void
    add(const std::string &value)
    {
        items.push_back(value);
    }
    bool
    empty() const
    {
        return items.empty();
    }
};

/* Typed options for the rnp command. */
enum class RnpCommand {
    None,
    Help,
    Version,
    Capabilities,
    ExplainPolicy,
    Protect,
    Process,
    ListPackets,
    Dearmor,
    Enarmor,
};

enum class RnpUserCommand {
    None,
    Help,
    Version,
    Capabilities,
    ExplainPolicy,
    Encrypt,
    Decrypt,
    Sign,
    Clearsign,
    Verify,
    VerifyCat,
    Symmetric,
    Dearmor,
    Enarmor,
    ListPackets,
};

struct RnpOptions {
    RnpCommand     command = RnpCommand::None;
    RnpUserCommand user_command = RnpUserCommand::None;
    bool           help_requested = false;
    bool           command_conflict = false;

    bool encrypt_pk = false;
    bool encrypt_sk = false;
    bool sign_needed = false;
    bool cleartext = false;
    bool needs_sec_key = false;
    bool no_output = false;
    bool dump_decrypt = false;

    KeystoreConfig keystore;
    PasswordSource password;
    RecipientList  recipients;
    SignerList     signers;

    std::vector<std::string> shares;
    std::vector<std::string> share_passphrases;

    bool armor = false;
    bool detach = false;
    bool text = false;
    bool timestamp = false;
    bool allow_weak_hash = false;
    bool allow_sha1_key_sigs = false;
    bool permissive = false;
    bool overwrite = false;
    bool json = false;
    bool grips = false;
    bool mpis = false;
    bool raw = false;
    bool strip_confidential = false;
    bool notty = false;
    bool nowrap = false;
    bool allow_old_ciphers = false;
    bool allow_legacy_encryption = false;
    bool allow_hidden = false;
    bool allow_unprotected = false;
    bool authenticated_output = false;
    bool unwrap = false;
    bool coredumps = false;
    bool v3_pkesk_only = false;
    bool enable_v6_skesk = false;
    bool no_pqc_sign_subkey = false;

    Optional<std::string> armor_data_type;
    Optional<std::string> hash;
    Optional<std::string> cipher;
    Optional<std::string> output;
    Optional<std::string> results;
    Optional<std::string> receipt;
    Optional<std::string> receipt_key;
    Optional<std::string> creation;
    Optional<std::string> expiration;
    Optional<std::string> source;
    Optional<std::string> current_time;
    Optional<std::string> set_filename;
    bool                  for_your_eyes_only = false;
    bool                  force = false;
    Optional<std::string> aead;
    Optional<int>         aead_chunk_bits;
    Optional<int>         s2k_iter;
    Optional<int>         s2k_msec;
    Optional<int>         zlevel;
    Optional<std::string> zalg;
    Optional<std::string> security_profile;
    Optional<std::string> policy_file;
    Optional<std::string> system_crypto_policy_file;
    Optional<std::string> operation;
    Optional<std::string> algorithm;
    /* --explain-policy subject descriptor attributes */
    Optional<int>         key_bits;
    Optional<std::string> curve;
    Optional<int>         key_version;
    Optional<int>         strength;
    Optional<int>         pqc_category;
    Optional<std::string> usage;
    Optional<std::string> key_usage;
    Optional<std::string> integrity;
    Optional<int>         seipd_version;
    Optional<std::string> s2k_type;
    Optional<int>         subject_s2k_iterations;
    Optional<int>         subject_created;
};

/* Typed options for the rnpsop command, shared by all subcommands. */
struct SopOptions {
    bool debug = false;
    bool armor = true;

    bool extended = false;
    bool backend = false;
    bool sop_spec = false;
    bool sopv = false;
    bool addr_spec_only = false;
    bool no_require_self_sig = false;
    bool signing_only = false;
    bool revoke_deprecated_keys = false;
    bool no_added_capabilities = false;
    bool authenticated_output = false;

    bool has_signatures_out = false;
    bool has_micalg_out = false;
    bool has_verifications_out = false;
    bool has_session_key_out = false;
    bool has_profile = false;
    bool has_for = false;
    bool has_password = false;
    bool has_new_password = false;
    bool has_validate_at = false;
    bool validate_at_none = false;

    bool given_not_before = false;
    bool has_not_before = false;
    bool given_not_after = false;
    bool has_not_after = false;
    bool given_verify_not_before = false;
    bool has_verify_not_before = false;
    bool given_verify_not_after = false;
    bool has_verify_not_after = false;

    uint64_t not_before = 0;
    uint64_t not_after = 0;
    uint64_t verify_not_before = 0;
    uint64_t verify_not_after = 0;
    uint64_t validate_at = 0;

    std::string signatures_out;
    std::string micalg_out;
    std::string verifications_out;
    std::string session_key_out;
    std::string receipt;
    bool        has_receipt = false;
    std::string as = "binary";
    std::string profile;
    std::string for_mode = "any";
    std::string generated_password;
    std::string new_password;

    std::vector<std::string> skesk_passwords;
    std::vector<std::string> key_passwords;
    std::vector<std::string> confirm_key_passwords;
    std::vector<std::string> old_passwords;
    std::vector<std::string> session_key_args;
    std::vector<std::string> receipt_key_args;
    std::vector<std::string> with_key_args;
    std::vector<std::string> sign_args;
    std::vector<std::string> verify_args;
    std::vector<std::string> userids;
    std::vector<std::string> merge_certs;
    std::vector<std::string> resource_limits;
};

/* Typed options for the rnpkeys command. */
enum class RnpkeysCommand {
    None,
    ListKeys,
    ExportKey,
    ExportAutocryptKey,
    Import,
    ImportKeys,
    ImportSigs,
    GenerateKey,
    ExportRev,
    RevokeKey,
    RemoveKey,
    EditKey,
    MigratePqc,
    ShowPhoto,
    Audit,
    SplitPassphrase,
    RebuildKeyringCache,
    Help,
    Version,
};

struct RnpkeysOptions {
    RnpkeysCommand command = RnpkeysCommand::None;
    bool           help_requested = false;
    bool           command_conflict = false;

    KeystoreConfig keystore;
    PasswordSource password;
    UserIDList     userids;

    std::vector<std::string> shares;
    std::vector<std::string> share_passphrases;

    bool expert = false;
    bool with_sigs = false;
    bool overwrite = false;
    bool force = false;
    bool secret = false;
    bool permissive = false;
    bool notty = false;
    bool fix_cv25519_bits = false;
    bool chk_cv25519_bits = false;
    bool add_subkey = false;
    bool dry_run = false;
    bool batch = false;
    bool allow_old_ciphers = false;
    bool allow_weak_hash = false;
    bool allow_sha1_key_sigs = false;
    bool verbose = false;
    bool json = false;
    bool coredumps = false;

    Optional<std::string> list_format;
    Optional<int>         numbits;
    Optional<int>         sub_numbits;
    Optional<int>         threshold;
    Optional<std::string> alg;
    Optional<std::string> sub_alg;
    Optional<std::string> hash;
    Optional<std::string> cipher;
    Optional<int>         s2k_iter;
    Optional<int>         s2k_msec;
    Optional<std::string> expiration;
    Optional<std::string> results;
    Optional<std::string> output;
    Optional<std::string> rev_type;
    Optional<std::string> rev_reason;
    Optional<std::string> add_photo;
    Optional<std::string> set_expire;
    Optional<std::string> set_revoker;
    bool                  clear_revoker = false;
    Optional<std::string> current_time;
};

} // namespace cli

#endif
