/*
 * Detached sign/verify benchmarks over a fixed 1 MiB payload (issue #510).
 *
 * Copyright (c) 2026 Ribose Inc.
 * All rights reserved.
 */

#include "bench-utils.hpp"

namespace rnp_bench {

namespace {

/** args: 0 = RSA-2048, 1 = Ed25519, 2 = ML-DSA-65+Ed25519, 3 = ML-DSA-87+Ed448 */
class SigBench : public benchmark::Fixture {
  public:
    void
    SetUp(const benchmark::State &state)
    {
        ffi_.reset(new Ffi());
        switch (state.range(0)) {
        case 0:
            key_ = generate_primary(ffi_->handle, "RSA", 2048);
            break;
        case 1:
            key_ = generate_primary(ffi_->handle, "ED25519");
            break;
        case 2:
            key_ = generate_primary(ffi_->handle, "ML-DSA-65+ED25519");
            break;
        case 3:
            key_ = generate_primary(ffi_->handle, "ML-DSA-87+ED448");
            break;
        default:
            throw std::runtime_error("unknown signature key code");
        }
    }

    void
    TearDown(const benchmark::State &)
    {
        if (key_) {
            rnp_key_handle_destroy(key_);
            key_ = NULL;
        }
        ffi_.reset();
    }

    Ffi *
    ffi() const
    {
        return ffi_.get();
    }
    rnp_key_handle_t
    key() const
    {
        return key_;
    }

  private:
    std::unique_ptr<Ffi> ffi_;
    rnp_key_handle_t     key_ = NULL;
};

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

const char *
sig_label(int code)
{
    switch (code) {
    case 0:
        return "detached RSA-2048";
    case 1:
        return "detached Ed25519";
    case 2:
        return "detached ML-DSA-65+Ed25519";
    default:
        return "detached ML-DSA-87+Ed448";
    }
}

} // namespace

BENCHMARK_DEFINE_F(SigBench, Sign)
(benchmark::State &state)
{
    const auto &  payload = payload_1mib();
    const char *  label = sig_label(state.range(0));
    rnp_op_sign_t op = NULL;
    for (auto _ : state) {
        rnp_input_t  input = memory_input(payload.data(), payload.size());
        rnp_output_t sig = memory_output();
        check(rnp_op_sign_detached_create(&op, ffi()->handle, input, sig),
              "rnp_op_sign_detached_create");
        check(rnp_op_sign_add_signature(op, key(), NULL), "rnp_op_sign_add_signature");
        check(rnp_op_sign_set_hash(op, "SHA256"), "rnp_op_sign_set_hash");
        check(rnp_op_sign_execute(op), "rnp_op_sign_execute");
        check(rnp_op_sign_destroy(op), "rnp_op_sign_destroy");
        op = NULL;
        check(rnp_output_destroy(sig), "rnp_output_destroy");
        check(rnp_input_destroy(input), "rnp_input_destroy");
    }
    state.SetLabel(label);
}

BENCHMARK_DEFINE_F(SigBench, Verify)
(benchmark::State &state)
{
    /* produce the signature once; the benchmark measures verification only */
    const auto &  payload = payload_1mib();
    rnp_input_t   input = memory_input(payload.data(), payload.size());
    rnp_output_t  sigout = memory_output();
    rnp_op_sign_t sop = NULL;
    check(rnp_op_sign_detached_create(&sop, ffi()->handle, input, sigout),
          "rnp_op_sign_detached_create");
    check(rnp_op_sign_add_signature(sop, key(), NULL), "rnp_op_sign_add_signature");
    check(rnp_op_sign_set_hash(sop, "SHA256"), "rnp_op_sign_set_hash");
    check(rnp_op_sign_execute(sop), "rnp_op_sign_execute");
    check(rnp_op_sign_destroy(sop), "rnp_op_sign_destroy");
    check(rnp_input_destroy(input), "rnp_input_destroy");

    uint8_t *sigbuf = NULL;
    size_t   siglen = 0;
    check(rnp_output_memory_get_buf(sigout, &sigbuf, &siglen, true),
          "rnp_output_memory_get_buf");
    check(rnp_output_destroy(sigout), "rnp_output_destroy");
    std::unique_ptr<uint8_t, void (*)(void *)> sigbuf_guard{
      sigbuf, [](void *p) { rnp_buffer_destroy(p); }};
    sigbuf = NULL;

    const char *label = sig_label(state.range(0));
    for (auto _ : state) {
        rnp_input_t     data = memory_input(payload.data(), payload.size());
        rnp_input_t     sig = memory_input(sigbuf_guard.get(), siglen);
        rnp_op_verify_t op = NULL;
        check(rnp_op_verify_detached_create(&op, ffi()->handle, data, sig),
              "rnp_op_verify_detached_create");
        check(rnp_op_verify_execute(op), "rnp_op_verify_execute");
        size_t count = 0;
        check(rnp_op_verify_get_signature_count(op, &count),
              "rnp_op_verify_get_signature_count");
        if (count != 1) {
            state.SkipWithError("expected exactly one signature");
            return;
        }
        rnp_op_verify_signature_t vsig = NULL;
        check(rnp_op_verify_get_signature_at(op, 0, &vsig), "rnp_op_verify_get_signature_at");
        if (rnp_op_verify_signature_get_status(vsig) != RNP_SUCCESS) {
            state.SkipWithError("signature did not verify");
            return;
        }
        check(rnp_op_verify_destroy(op), "rnp_op_verify_destroy");
        check(rnp_input_destroy(data), "rnp_input_destroy");
        check(rnp_input_destroy(sig), "rnp_input_destroy");
    }
    state.SetLabel(label);
}

static const bool sig_registered = [] {
    BENCHMARK_REGISTER_F(SigBench, Sign)->Arg(0)->Arg(1)->Arg(2)->Arg(3);
    BENCHMARK_REGISTER_F(SigBench, Verify)->Arg(0)->Arg(1)->Arg(2)->Arg(3);
    return true;
}();

} // namespace rnp_bench
