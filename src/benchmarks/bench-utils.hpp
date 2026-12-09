/*
 * Shared helpers for the rnp-bench harness (issue #510).
 *
 * Everything runs over the public librnp FFI so the numbers reflect what
 * library consumers see, not internal code paths.
 *
 * Copyright (c) 2026 Ribose Inc.
 * All rights reserved.
 */

#pragma once

#include <benchmark/benchmark.h>
#include <rnp/rnp.h>
#include <rnp/rnp_err.h>

#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

namespace rnp_bench {

/** Throw std::runtime_error on RNP failure. A benchmark that silently
 *  measures nothing is worse than an aborted run. */
void check(rnp_result_t err, const char *what);

/** RAII wrapper over rnp_ffi_t with an empty GPG-format keyring and a fixed
 *  password provider, so nothing ever blocks on user input. Keys generated
 *  through the helpers below are unprotected, so the provider normally is
 *  not invoked at all. */
class Ffi {
  public:
    Ffi();
    ~Ffi();
    Ffi(const Ffi &) = delete;
    Ffi &operator=(const Ffi &) = delete;

    rnp_ffi_t handle = nullptr;
};

/** Generate a primary key (unprotected) directly into ffi's keyring and
 *  return a handle the caller must destroy. bits is ignored when 0, curve
 *  when nullptr. encrypt_usage grants the "encrypt" usage, needed for
 *  primary RSA recipients which otherwise are sign+certify only. */
rnp_key_handle_t generate_primary(rnp_ffi_t   ffi,
                                  const char *alg,
                                  uint32_t    bits = 0,
                                  const char *curve = nullptr,
                                  bool        encrypt_usage = false);

/** Generate an encryption subkey under an existing primary key. */
void generate_subkey(rnp_ffi_t        ffi,
                     rnp_key_handle_t primary,
                     const char *     alg,
                     const char *     curve = nullptr);

/** Deterministic 1 MiB payload shared by the data-processing benchmarks. */
const std::vector<uint8_t> &payload_1mib();

/** Reader-friendly benchmark name suffix helpers. */
std::string recipient_name(int code); // 0 = RSA-2048, 1 = ECDH (ECDSA P-256 + ECDH subkey)

} // namespace rnp_bench
