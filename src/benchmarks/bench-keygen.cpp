/*
 * Key generation benchmarks (issue #510).
 *
 * Each iteration generates a fresh, unprotected key directly through the
 * FFI. Unprotected keys keep S2K cost out of the numbers, so the timings
 * reflect pure asymmetric-key math.
 *
 * Copyright (c) 2026 Ribose Inc.
 * All rights reserved.
 */

#include "bench-utils.hpp"

namespace rnp_bench {

class KeygenBench : public benchmark::Fixture {
  public:
    void
    SetUp(const benchmark::State &)
    {
        ffi_.reset(new Ffi());
    }

    void
    TearDown(const benchmark::State &)
    {
        ffi_.reset();
    }

  protected:
    std::unique_ptr<Ffi> ffi_;
};

/* args: {code} -> {name, alg, bits, curve, needs-pqc-enc-companion} */

BENCHMARK_DEFINE_F(KeygenBench, Generate)
(benchmark::State &state)
{
    const int        code = state.range(0);
    rnp_key_handle_t key = NULL;
    for (auto _ : state) {
        switch (code) {
        case 0: /* RSA-2048 */
            key = generate_primary(ffi_->handle, "RSA", 2048);
            break;
        case 1: /* RSA-4096 */
            key = generate_primary(ffi_->handle, "RSA", 4096);
            break;
        case 2: /* Ed25519 */
            key = generate_primary(ffi_->handle, "ED25519");
            break;
        case 3: /* ECDSA P-256 */
            key = generate_primary(ffi_->handle, "ECDSA", 0, "NIST P-256");
            break;
        case 4: /* ML-DSA-65+Ed25519 */
            key = generate_primary(ffi_->handle, "ML-DSA-65+ED25519");
            break;
        case 5: /* ML-KEM-768+X25519: ML-DSA-65+ED25519 primary + ML-KEM subkey */
            key = generate_primary(ffi_->handle, "ML-DSA-65+ED25519");
            generate_subkey(ffi_->handle, key, "ML-KEM-768+X25519");
            break;
        default:
            state.SkipWithError("unknown keygen code");
            return;
        }
        check(rnp_key_handle_destroy(key), "rnp_key_handle_destroy");
        key = NULL;
    }
    switch (code) {
    case 0:
        state.SetLabel("RSA-2048");
        break;
    case 1:
        state.SetLabel("RSA-4096");
        break;
    case 2:
        state.SetLabel("Ed25519");
        break;
    case 3:
        state.SetLabel("ECDSA-P256");
        break;
    case 4:
        state.SetLabel("ML-DSA-65+Ed25519");
        break;
    case 5:
        state.SetLabel("ML-KEM-768+X25519 (with ML-DSA-65+Ed25519 primary)");
        break;
    }
}

/* keygen is slow and high-variance; a few samples are enough and keep the
 * whole suite inside its wall-clock budget */
static const bool keygen_registered = [] {
    BENCHMARK_REGISTER_F(KeygenBench, Generate)
      ->Arg(0)
      ->Arg(1)
      ->Arg(2)
      ->Arg(3)
      ->Arg(4)
      ->Arg(5)
      ->MinTime(0.5);
    return true;
}();

} // namespace rnp_bench
