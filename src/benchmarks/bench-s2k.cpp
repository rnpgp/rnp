/*
 * String-to-key benchmark (issue #2982): Argon2 key unlock with the default
 * RFC 9106 second parameter set (t=3, p=4, m=64 MiB) on a protected key.
 *
 * Copyright (c) 2026 Ribose Inc.
 * All rights reserved.
 */

#include "bench-utils.hpp"

namespace rnp_bench {

namespace {

const char *const BENCH_PASSWORD = "rnp-bench password";

class S2kBench : public benchmark::Fixture {
  public:
    void
    SetUp(benchmark::State &state)
    {
        ffi_.reset(new Ffi());
        key_ = generate_primary(ffi_->handle, "ED25519");
        rnp_protection_params_t params = {};
        params.s2k_type = "Argon2";
        rnp_result_t ret = rnp_key_protect_ex(key_, BENCH_PASSWORD, &params);
        if (ret == RNP_ERROR_NOT_SUPPORTED) {
            state.SkipWithError("Argon2 S2K requires ENABLE_CRYPTO_REFRESH");
            rnp_key_handle_destroy(key_);
            key_ = NULL;
            return;
        }
        check(ret, "rnp_key_protect_ex");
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

  protected:
    std::unique_ptr<Ffi> ffi_;
    rnp_key_handle_t     key_ = NULL;
};

BENCHMARK_DEFINE_F(S2kBench, Argon2Unlock)
(benchmark::State &state)
{
    for (auto _ : state) {
        check(rnp_key_unlock(key_, BENCH_PASSWORD), "rnp_key_unlock");
        check(rnp_key_lock(key_), "rnp_key_lock");
    }
    state.SetLabel("Argon2id t=3 p=4 m=64MiB");
    state.counters["derivations"] = benchmark::Counter(
      static_cast<double>(state.iterations()), benchmark::Counter::kIsRate);
}

BENCHMARK_REGISTER_F(S2kBench, Argon2Unlock)->MinTime(0.5);

} // namespace

} // namespace rnp_bench
