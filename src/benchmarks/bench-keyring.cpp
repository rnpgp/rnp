/*
 * Keyring-load benchmark (issue #510).
 *
 * A 1000-key public keyring is generated once per build directory into
 * ${CMAKE_BINARY_DIR}/bench-data/ (NOT committed) and cached there, so
 * repeated runs only pay the load cost. The one-time generation uses fast
 * Ed25519 keys with distinct userids, which is the realistic shape of a
 * large pubring.
 *
 * Copyright (c) 2026 Ribose Inc.
 * All rights reserved.
 */

#include "bench-utils.hpp"

#include <cstdio>
#include <stdexcept>
#include <string>

#include <sys/stat.h>
#ifdef _WIN32
#include <direct.h>
#define RNP_BENCH_MKDIR(p) _mkdir(p)
#else
#define RNP_BENCH_MKDIR(p) mkdir(p, 0755)
#endif

#ifndef RNP_BENCH_DATA_DIR
#error "RNP_BENCH_DATA_DIR must be defined by the build system"
#endif

namespace rnp_bench {

namespace {

const size_t RING_KEYS = 1000;

std::string
ring_path()
{
    return std::string(RNP_BENCH_DATA_DIR) + "/pubring-1000.gpg";
}

/** Generate the cached pubring unless it already exists from a previous run. */
void
ensure_ring_file()
{
    const std::string dir = RNP_BENCH_DATA_DIR;
    RNP_BENCH_MKDIR(dir.c_str()); /* EEXIST is fine */
    const std::string path = ring_path();
    FILE *            f = fopen(path.c_str(), "rb");
    if (f) {
        fclose(f);
        return; /* cached from a previous run */
    }
    Ffi ffi;
    for (size_t i = 0; i < RING_KEYS; i++) {
        char uid[64];
        snprintf(uid, sizeof(uid), "bench-key-%04zu", i);
        rnp_op_generate_t op = NULL;
        check(rnp_op_generate_create(&op, ffi.handle, "ED25519"), "rnp_op_generate_create");
        check(rnp_op_generate_set_userid(op, uid), "rnp_op_generate_set_userid");
        check(rnp_op_generate_execute(op), "rnp_op_generate_execute");
        check(rnp_op_generate_destroy(op), "rnp_op_generate_destroy");
    }
    rnp_output_t out = NULL;
    check(rnp_output_to_path(&out, path.c_str()), "rnp_output_to_path");
    check(rnp_save_keys(ffi.handle, "GPG", out, RNP_LOAD_SAVE_PUBLIC_KEYS), "rnp_save_keys");
    check(rnp_output_destroy(out), "rnp_output_destroy");
}

} // namespace

class KeyringLoadBench : public benchmark::Fixture {
  public:
    void
    SetUp(const benchmark::State &)
    {
        ensure_ring_file();
    }
};

BENCHMARK_DEFINE_F(KeyringLoadBench, LoadPubring)
(benchmark::State &state)
{
    const std::string path = ring_path();
    for (auto _ : state) {
        Ffi         ffi;
        rnp_input_t input = NULL;
        check(rnp_input_from_path(&input, path.c_str()), "rnp_input_from_path");
        check(rnp_load_keys(
                ffi.handle, "GPG", input, RNP_LOAD_SAVE_PUBLIC_KEYS | RNP_LOAD_SAVE_NO_CACHE),
              "rnp_load_keys");
        check(rnp_input_destroy(input), "rnp_input_destroy");
    }
    state.SetItemsProcessed(state.iterations() * RING_KEYS);
    state.SetLabel("1000-key pubring (KBX)");
}

BENCHMARK_REGISTER_F(KeyringLoadBench, LoadPubring);

BENCHMARK_DEFINE_F(KeyringLoadBench, LoadPubringCached)
(benchmark::State &state)
{
    const std::string path = ring_path();
    /* Populate the parsed-keyring cache once, outside the measured loop, then measure a
     * second load through the cache path. */
    {
        Ffi         ffi;
        rnp_input_t input = NULL;
        check(rnp_input_from_path(&input, path.c_str()), "rnp_input_from_path");
        check(
          rnp_load_keys(
            ffi.handle, "GPG", input, RNP_LOAD_SAVE_PUBLIC_KEYS | RNP_LOAD_SAVE_REBUILD_CACHE),
          "rnp_load_keys");
        check(rnp_input_destroy(input), "rnp_input_destroy");
    }
    for (auto _ : state) {
        Ffi         ffi;
        rnp_input_t input = NULL;
        check(rnp_input_from_path(&input, path.c_str()), "rnp_input_from_path");
        check(rnp_load_keys(ffi.handle, "GPG", input, RNP_LOAD_SAVE_PUBLIC_KEYS),
              "rnp_load_keys");
        check(rnp_input_destroy(input), "rnp_input_destroy");
    }
    state.SetItemsProcessed(state.iterations() * RING_KEYS);
    state.SetLabel("1000-key pubring (GPG, cached)");
}

BENCHMARK_REGISTER_F(KeyringLoadBench, LoadPubringCached);

} // namespace rnp_bench
