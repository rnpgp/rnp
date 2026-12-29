/*
 * Encrypt/decrypt benchmarks over a fixed 1 MiB payload (issue #510).
 *
 * variants:
 *   SEIPD v1 (CFB, no AEAD) and SEIPD v2 (PKESK v6 + AEAD-OCB)
 *   recipients: RSA-2048 primary, ECDH (ECDSA P-256 primary + ECDH subkey)
 *
 * Copyright (c) 2026 Ribose Inc.
 * All rights reserved.
 */

#include "bench-utils.hpp"

#include <algorithm>
#include <cstring>

namespace rnp_bench {

namespace {

/* args: {recipient 0 = RSA / 1 = ECDH, seipd 0 = v1 CFB / 1 = v2 OCB} */
class EncBench : public benchmark::Fixture {
  public:
    void
    SetUp(const benchmark::State &state)
    {
        ffi_.reset(new Ffi());
        if (state.range(0) == 0) {
            /* The security profile marks RSA encryption as insecure for new
             * encryption unless explicitly enabled, the way
             * `rnp --allow-legacy-encryption` does. */
            check(rnp_add_security_rule(ffi_->handle,
                                        RNP_FEATURE_PK_ALG,
                                        "RSA",
                                        RNP_SECURITY_OVERRIDE | RNP_SECURITY_ENCRYPT,
                                        0,
                                        RNP_SECURITY_DEFAULT),
                  "rnp_add_security_rule");
        }
        switch (state.range(0)) {
        case 0: {
            rnp_key_handle_t key = generate_primary(ffi_->handle, "RSA", 2048, NULL, true);
            recipient_ = key;
            break;
        }
        case 1: {
            rnp_key_handle_t key = generate_primary(ffi_->handle, "ECDSA", 0, "NIST P-256");
            generate_subkey(ffi_->handle, key, "ECDH", "NIST P-256");
            recipient_ = key;
            break;
        }
        default:
            throw std::runtime_error("unknown recipient code");
        }
    }

    void
    TearDown(const benchmark::State &)
    {
        if (recipient_) {
            rnp_key_handle_destroy(recipient_);
            recipient_ = NULL;
        }
        ffi_.reset();
    }

    Ffi *
    ffi() const
    {
        return ffi_.get();
    }
    rnp_key_handle_t
    recipient() const
    {
        return recipient_;
    }

  private:
    std::unique_ptr<Ffi> ffi_;
    rnp_key_handle_t     recipient_ = NULL;
};

void
configure_op(rnp_op_encrypt_t op, rnp_key_handle_t recipient, int seipd)
{
    check(rnp_op_encrypt_add_recipient(op, recipient), "rnp_op_encrypt_add_recipient");
    if (seipd == 0) {
        /* v1: CFB mode, no AEAD (the default) */
        check(rnp_op_encrypt_set_aead(op, "None"), "rnp_op_encrypt_set_aead");
    } else {
        /* v2: PKESK v6 + AEAD-OCB => SEIPDv2 per RFC 9580 */
        check(rnp_op_encrypt_enable_pkesk_v6(op), "rnp_op_encrypt_enable_pkesk_v6");
        check(rnp_op_encrypt_set_aead(op, "OCB"), "rnp_op_encrypt_set_aead");
    }
}

void
check_seipd_variant(rnp_op_verify_t op, benchmark::State &state, int seipd)
{
    char *mode = NULL;
    char *cipher = NULL;
    bool  valid = false;
    check(rnp_op_verify_get_protection_info(op, &mode, &cipher, &valid),
          "rnp_op_verify_get_protection_info");
    const bool saw_ocb = strstr(mode, "aead") != NULL;
    const bool right_mode = ((seipd == 1) == saw_ocb);
    rnp_buffer_destroy(mode);
    rnp_buffer_destroy(cipher);
    if (!valid) {
        state.SkipWithError("no integrity protection");
        return;
    }
    if (!right_mode) {
        state.SkipWithError("wrong protection mode");
        return;
    }
}

rnp_input_t
memory_input(const void *data, size_t size)
{
    rnp_input_t input = NULL;
    check(rnp_input_from_memory(&input, static_cast<const uint8_t *>(data), size, false),
          "rnp_input_from_memory");
    return input;
}

rnp_output_t
memory_output()
{
    rnp_output_t output = NULL;
    check(rnp_output_to_memory(&output, 0), "rnp_output_to_memory");
    return output;
}

} // namespace

BENCHMARK_DEFINE_F(EncBench, Encrypt)
(benchmark::State &state)
{
    const auto &payload = payload_1mib();
    state.SetLabel((state.range(1) == 0 ? "SEIPD v1 CFB/" : "SEIPD v2 OCB/") +
                   recipient_name(state.range(0)));
    for (auto _ : state) {
        rnp_input_t      input = memory_input(payload.data(), payload.size());
        rnp_output_t     output = memory_output();
        rnp_op_encrypt_t op = NULL;
        check(rnp_op_encrypt_create(&op, ffi()->handle, input, output),
              "rnp_op_encrypt_create");
        configure_op(op, recipient(), state.range(1));
        check(rnp_op_encrypt_execute(op), "rnp_op_encrypt_execute");
        check(rnp_op_encrypt_destroy(op), "rnp_op_encrypt_destroy");
        check(rnp_output_destroy(output), "rnp_output_destroy");
        check(rnp_input_destroy(input), "rnp_input_destroy");
    }
}

BENCHMARK_DEFINE_F(EncBench, Decrypt)
(benchmark::State &state)
{
    /* encrypt the payload once; the benchmark measures decryption only */
    const auto & payload = payload_1mib();
    rnp_input_t  input = memory_input(payload.data(), payload.size());
    rnp_output_t out = memory_output();
    {
        rnp_op_encrypt_t op = NULL;
        check(rnp_op_encrypt_create(&op, ffi()->handle, input, out), "rnp_op_encrypt_create");
        configure_op(op, recipient(), state.range(1));
        check(rnp_op_encrypt_execute(op), "rnp_op_encrypt_execute");
        check(rnp_op_encrypt_destroy(op), "rnp_op_encrypt_destroy");
    }
    check(rnp_input_destroy(input), "rnp_input_destroy");
    uint8_t *ctbuf = NULL;
    size_t   ctlen = 0;
    check(rnp_output_memory_get_buf(out, &ctbuf, &ctlen, true), "rnp_output_memory_get_buf");
    check(rnp_output_destroy(out), "rnp_output_destroy");
    std::unique_ptr<uint8_t, void (*)(void *)> ct_guard{
      ctbuf, [](void *p) { rnp_buffer_destroy(p); }};

    state.SetLabel((state.range(1) == 0 ? "SEIPD v1 CFB/" : "SEIPD v2 OCB/") +
                   recipient_name(state.range(0)));
    for (auto _ : state) {
        rnp_input_t     ct = memory_input(ct_guard.get(), ctlen);
        rnp_output_t    pt = memory_output();
        rnp_op_verify_t op = NULL;
        check(rnp_op_verify_create(&op, ffi()->handle, ct, pt), "rnp_op_verify_create");
        check(rnp_op_verify_execute(op), "rnp_op_verify_execute");
        check_seipd_variant(op, state, state.range(1));
        check(rnp_op_verify_destroy(op), "rnp_op_verify_destroy");
        check(rnp_output_destroy(pt), "rnp_output_destroy");
        check(rnp_input_destroy(ct), "rnp_input_destroy");
    }
}

static const bool enc_registered = [] {
    BENCHMARK_REGISTER_F(EncBench, Encrypt)
      ->Args({0, 0})
      ->Args({0, 1})
      ->Args({1, 0})
      ->Args({1, 1});
    BENCHMARK_REGISTER_F(EncBench, Decrypt)
      ->Args({0, 0})
      ->Args({0, 1})
      ->Args({1, 0})
      ->Args({1, 1});
    return true;
}();

/* Encrypt to many recipients: every recipient adds one independent PKESK
 * public-key operation on top of the single session key encryption. */
class MultiRecipientBench : public benchmark::Fixture {
  public:
    void
    SetUp(const benchmark::State &state)
    {
        ffi_.reset(new Ffi());
        const size_t count = state.range(0);
        recipients_.reserve(count);
        for (size_t i = 0; i < count; i++) {
            rnp_key_handle_t key = generate_primary(ffi_->handle, "ECDSA", 0, "NIST P-256");
            generate_subkey(ffi_->handle, key, "ECDH", "NIST P-256");
            recipients_.push_back(key);
        }
    }

    void
    TearDown(const benchmark::State &)
    {
        for (auto *key : recipients_) {
            rnp_key_handle_destroy(key);
        }
        recipients_.clear();
        ffi_.reset();
    }

    Ffi *
    ffi() const
    {
        return ffi_.get();
    }
    const std::vector<rnp_key_handle_t> &
    recipients() const
    {
        return recipients_;
    }

  private:
    std::unique_ptr<Ffi>          ffi_;
    std::vector<rnp_key_handle_t> recipients_;
};

BENCHMARK_DEFINE_F(MultiRecipientBench, Encrypt)
(benchmark::State &state)
{
    const auto &payload = payload_1mib();
    state.SetLabel(std::to_string(state.range(0)) + " ECDH recipients");
    for (auto _ : state) {
        rnp_input_t      input = memory_input(payload.data(), payload.size());
        rnp_output_t     output = memory_output();
        rnp_op_encrypt_t op = NULL;
        check(rnp_op_encrypt_create(&op, ffi()->handle, input, output),
              "rnp_op_encrypt_create");
        for (auto *recipient : recipients()) {
            check(rnp_op_encrypt_add_recipient(op, recipient), "rnp_op_encrypt_add_recipient");
        }
        check(rnp_op_encrypt_execute(op), "rnp_op_encrypt_execute");
        check(rnp_op_encrypt_destroy(op), "rnp_op_encrypt_destroy");
        check(rnp_output_destroy(output), "rnp_output_destroy");
        check(rnp_input_destroy(input), "rnp_input_destroy");
    }
}

static const bool multi_registered = [] {
    BENCHMARK_REGISTER_F(MultiRecipientBench, Encrypt)->Arg(1)->Arg(16)->Arg(64)->Arg(256);
    return true;
}();

/* Key ID of the encryption subkey selected for a generated primary key, as
 * raw bytes. */
static std::vector<uint8_t>
encryption_subkey_keyid(rnp_key_handle_t primary)
{
    rnp_key_handle_t sub = NULL;
    check(rnp_key_get_subkey_at(primary, 0, &sub), "rnp_key_get_subkey_at");
    char *hex = NULL;
    check(rnp_key_get_keyid(sub, &hex), "rnp_key_get_keyid");
    std::vector<uint8_t> keyid;
    for (size_t i = 0; hex[i] && hex[i + 1]; i += 2) {
        auto nibble = [](char c) -> uint8_t {
            if ((c >= '0') && (c <= '9')) {
                return static_cast<uint8_t>(c - '0');
            }
            if ((c >= 'a') && (c <= 'f')) {
                return static_cast<uint8_t>(c - 'a' + 10);
            }
            if ((c >= 'A') && (c <= 'F')) {
                return static_cast<uint8_t>(c - 'A' + 10);
            }
            throw std::runtime_error("invalid key id");
        };
        keyid.push_back(static_cast<uint8_t>((nibble(hex[i]) << 4) | nibble(hex[i + 1])));
    }
    rnp_buffer_destroy(hex);
    check(rnp_key_handle_destroy(sub), "rnp_key_handle_destroy");
    return keyid;
}

/* Turn the first PKESK of a single-recipient message into a hidden-recipient
 * PKESK by zeroing the stored recipient key ID. The key ID appears only in the
 * leading PKESK packet of a message we just generated. */
static void
make_hidden_recipient(std::vector<uint8_t> &msg, const std::vector<uint8_t> &keyid)
{
    const size_t limit = std::min<size_t>(msg.size(), 512);
    for (size_t i = 0; i + keyid.size() <= limit; i++) {
        if (std::equal(keyid.begin(), keyid.end(), msg.begin() + i)) {
            std::fill(msg.begin() + i, msg.begin() + i + keyid.size(), 0);
            return;
        }
    }
    throw std::runtime_error("recipient key id not found in the PKESK");
}

/* Decrypt a 1 MiB message whose single recipient is hidden, with N secret keys
 * loaded: the hidden search tries the candidate keys before the payload is
 * decrypted, and the matching key is the last one in the key ring. */
class HiddenRecipientBench : public benchmark::Fixture {
  public:
    void
    SetUp(const benchmark::State &state)
    {
        ffi_.reset(new Ffi());
        count_ = state.range(0);
        const auto &payload = payload_1mib();
        for (int i = 0; i < count_; i++) {
            rnp_key_handle_t key = generate_primary(ffi_->handle, "ECDSA", 0, "NIST P-256");
            generate_subkey(ffi_->handle, key, "ECDH", "NIST P-256");
            keys_.push_back(key);
        }
        std::vector<uint8_t> keyid = encryption_subkey_keyid(keys_.back());

        rnp_input_t      input = memory_input(payload.data(), payload.size());
        rnp_output_t     output = memory_output();
        rnp_op_encrypt_t op = NULL;
        check(rnp_op_encrypt_create(&op, ffi_->handle, input, output),
              "rnp_op_encrypt_create");
        check(rnp_op_encrypt_add_recipient(op, keys_.back()), "rnp_op_encrypt_add_recipient");
        check(rnp_op_encrypt_execute(op), "rnp_op_encrypt_execute");
        check(rnp_op_encrypt_destroy(op), "rnp_op_encrypt_destroy");
        check(rnp_input_destroy(input), "rnp_input_destroy");

        uint8_t *buf = NULL;
        size_t   len = 0;
        check(rnp_output_memory_get_buf(output, &buf, &len, true),
              "rnp_output_memory_get_buf");
        cipher_.assign(buf, buf + len);
        rnp_buffer_destroy(buf);
        check(rnp_output_destroy(output), "rnp_output_destroy");
        make_hidden_recipient(cipher_, keyid);
    }

    void
    TearDown(const benchmark::State &)
    {
        for (auto *key : keys_) {
            rnp_key_handle_destroy(key);
        }
        keys_.clear();
        cipher_.clear();
        ffi_.reset();
    }

    Ffi *
    ffi() const
    {
        return ffi_.get();
    }
    const std::vector<uint8_t> &
    cipher() const
    {
        return cipher_;
    }

  private:
    std::unique_ptr<Ffi>          ffi_;
    std::vector<rnp_key_handle_t> keys_;
    std::vector<uint8_t>          cipher_;
    int                           count_{0};
};

BENCHMARK_DEFINE_F(HiddenRecipientBench, Decrypt)
(benchmark::State &state)
{
    state.SetLabel(std::to_string(state.range(0)) + " ECDH keys");
    for (auto _ : state) {
        rnp_input_t     input = memory_input(cipher().data(), cipher().size());
        rnp_output_t    output = memory_output();
        rnp_op_verify_t verify = NULL;
        check(rnp_op_verify_create(&verify, ffi()->handle, input, output),
              "rnp_op_verify_create");
        check(rnp_op_verify_set_flags(verify, RNP_VERIFY_ALLOW_HIDDEN_RECIPIENT),
              "rnp_op_verify_set_flags");
        check(rnp_op_verify_execute(verify), "rnp_op_verify_execute");
        check(rnp_op_verify_destroy(verify), "rnp_op_verify_destroy");
        check(rnp_input_destroy(input), "rnp_input_destroy");
        check(rnp_output_destroy(output), "rnp_output_destroy");
    }
}

static const bool hidden_registered = [] {
    /* Each generated key pair is two secret-key objects (the ECDSA primary and its
     * ECDH subkey), and the per-PKESK hidden-recipient try limit is 64 candidate
     * keys, so at most 32 pairs can be swept before reaching the matching subkey. */
    BENCHMARK_REGISTER_F(HiddenRecipientBench, Decrypt)->Arg(1)->Arg(16)->Arg(32);
    return true;
}();

} // namespace rnp_bench
