/*
 * Shared helpers for the rnp-bench harness (issue #510).
 *
 * Copyright (c) 2026 Ribose Inc.
 * All rights reserved.
 */

#include "bench-utils.hpp"

#include <cstring>
#include <memory>

namespace rnp_bench {

void
check(rnp_result_t err, const char *what)
{
    if (err != RNP_SUCCESS) {
        char hex[16];
        snprintf(hex, sizeof(hex), "0x%08x", err);
        throw std::runtime_error(std::string(what) + " failed: " + hex);
    }
}

static bool
bench_pass_provider(rnp_ffi_t /*ffi*/,
                    void * /*app_ctx*/,
                    rnp_key_handle_t /*key*/,
                    const char * /*pgp_context*/,
                    char   buf[],
                    size_t buf_len)
{
    const char pass[] = "rnp-bench password";
    strncpy(buf, pass, buf_len - 1);
    buf[buf_len - 1] = '\0';
    return true;
}

Ffi::Ffi()
{
    check(rnp_ffi_create(&handle, "GPG", "GPG"), "rnp_ffi_create");
    check(rnp_ffi_set_pass_provider(handle, bench_pass_provider, nullptr),
          "rnp_ffi_set_pass_provider");
}

Ffi::~Ffi()
{
    if (handle) {
        rnp_ffi_destroy(handle);
    }
}

rnp_key_handle_t
generate_primary(
  rnp_ffi_t ffi, const char *alg, uint32_t bits, const char *curve, bool encrypt_usage)
{
    rnp_op_generate_t op = NULL;
    check(rnp_op_generate_create(&op, ffi, alg), "rnp_op_generate_create");
    if (bits) {
        check(rnp_op_generate_set_bits(op, bits), "rnp_op_generate_set_bits");
    }
    if (curve) {
        check(rnp_op_generate_set_curve(op, curve), "rnp_op_generate_set_curve");
    }
    if (encrypt_usage) {
        /* primary RSA keys are sign+certify by default */
        check(rnp_op_generate_add_usage(op, "encrypt"), "rnp_op_generate_add_usage");
    }
    /* deterministic key naming so later rnp_locate_key() calls work */
    std::string uid = std::string("rnp-bench-") + alg;
    if (bits) {
        uid += "-" + std::to_string(bits);
    }
    check(rnp_op_generate_set_userid(op, uid.c_str()), "rnp_op_generate_set_userid");
    check(rnp_op_generate_execute(op), "rnp_op_generate_execute");
    rnp_key_handle_t key = NULL;
    check(rnp_op_generate_get_key(op, &key), "rnp_op_generate_get_key");
    check(rnp_op_generate_destroy(op), "rnp_op_generate_destroy");
    return key;
}

void
generate_subkey(rnp_ffi_t ffi, rnp_key_handle_t primary, const char *alg, const char *curve)
{
    rnp_op_generate_t op = NULL;
    check(rnp_op_generate_subkey_create(&op, ffi, primary, alg),
          "rnp_op_generate_subkey_create");
    if (curve) {
        check(rnp_op_generate_set_curve(op, curve), "rnp_op_generate_set_curve");
    }
    check(rnp_op_generate_execute(op), "rnp_op_generate_execute");
    check(rnp_op_generate_destroy(op), "rnp_op_generate_destroy");
}

const std::vector<uint8_t> &
payload_1mib()
{
    static const std::vector<uint8_t> payload = [] {
        std::vector<uint8_t> data(1024 * 1024);
        /* fixed LCG so every run measures identical bytes */
        uint32_t x = 0x9e3779b9;
        for (size_t i = 0; i < data.size(); i++) {
            x = x * 1664525u + 1013904223u;
            data[i] = static_cast<uint8_t>(x >> 24);
        }
        return data;
    }();
    return payload;
}

std::string
recipient_name(int code)
{
    switch (code) {
    case 0:
        return "RSA";
    case 1:
        return "ECDH";
    default:
        throw std::runtime_error("unknown recipient code");
    }
}

} // namespace rnp_bench
