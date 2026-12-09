/*
 * Armor encode/decode benchmarks over a fixed 1 MiB payload (issue #510).
 *
 * Copyright (c) 2026 Ribose Inc.
 * All rights reserved.
 */

#include "bench-utils.hpp"

#include <cstring>

namespace rnp_bench {

namespace {

rnp_output_t
memory_output()
{
    rnp_output_t output = NULL;
    check(rnp_output_to_memory(&output, 0), "rnp_output_to_memory");
    return output;
}

/** Wrap the payload in ASCII armor once, for the decode benchmark. */
std::vector<uint8_t>
armored_payload()
{
    static const std::vector<uint8_t> armored = [] {
        rnp_output_t base = memory_output();
        rnp_output_t armor = NULL;
        check(rnp_output_to_armor(base, &armor, "message"), "rnp_output_to_armor");
        const auto &payload = payload_1mib();
        size_t      written = 0;
        check(rnp_output_write(armor, payload.data(), payload.size(), &written),
              "rnp_output_write");
        if (written != payload.size()) {
            throw std::runtime_error("short armor write");
        }
        check(rnp_output_destroy(armor), "rnp_output_destroy");
        uint8_t *buf = NULL;
        size_t   len = 0;
        check(rnp_output_memory_get_buf(base, &buf, &len, true), "rnp_output_memory_get_buf");
        check(rnp_output_destroy(base), "rnp_output_destroy");
        return std::vector<uint8_t>(buf, buf + len);
    }();
    return armored;
}

} // namespace

static void
ArmorEncode(benchmark::State &state)
{
    const auto &payload = payload_1mib();
    for (auto _ : state) {
        rnp_output_t base = memory_output();
        rnp_output_t armor = NULL;
        check(rnp_output_to_armor(base, &armor, "message"), "rnp_output_to_armor");
        size_t written = 0;
        check(rnp_output_write(armor, payload.data(), payload.size(), &written),
              "rnp_output_write");
        if (written != payload.size()) {
            state.SkipWithError("short armor write");
            return;
        }
        check(rnp_output_destroy(armor), "rnp_output_destroy");
        check(rnp_output_destroy(base), "rnp_output_destroy");
    }
    state.counters["in_MiB"] = benchmark::Counter(payload.size() / (1024.0 * 1024.0));
}

static void
ArmorDecode(benchmark::State &state)
{
    const auto armored = armored_payload();
    for (auto _ : state) {
        rnp_input_t  input = NULL;
        rnp_output_t output = memory_output();
        check(rnp_input_from_memory(&input, armored.data(), armored.size(), false),
              "rnp_input_from_memory");
        check(rnp_dearmor(input, output), "rnp_dearmor");
        check(rnp_input_destroy(input), "rnp_input_destroy");
        check(rnp_output_destroy(output), "rnp_output_destroy");
    }
    state.counters["in_MiB"] = benchmark::Counter(payload_1mib().size() / (1024.0 * 1024.0));
}

BENCHMARK(ArmorEncode);
BENCHMARK(ArmorDecode);

} // namespace rnp_bench
