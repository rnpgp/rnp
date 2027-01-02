/*
 * Copyright (c) 2026 [Ribose Inc](https://www.ribose.com).
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without modification,
 * are permitted provided that the following conditions are met:
 *
 * 1.  Redistributions of source code must retain the above copyright notice,
 *     this list of conditions and the following disclaimer.
 *
 * 2.  Redistributions in binary form must reproduce the above copyright notice,
 *     this list of conditions and the following disclaimer in the documentation
 *     and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
 * WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
 * DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
 * SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
 * CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
 * OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
 * OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

#include <atomic>
#include <cstdio>
#include <cstring>
#include <string>
#include <thread>
#include <vector>
#include <rnp/rnp.h>
#include "rnp_tests.h"
#include "support.h"
#include "logging.h"

static const char *THREAD_PAYLOAD = "multithreaded rnp ffi payload";
static const char *THREAD_PASSWORD = "multithread-password";

static rnp_result_t
thread_sign_verify(rnp_ffi_t ffi, rnp_key_handle_t key)
{
    rnp_input_t     input = NULL;
    rnp_output_t    output = NULL;
    rnp_op_sign_t   sign = NULL;
    rnp_op_verify_t verify = NULL;
    uint8_t *       signed_buf = NULL;
    size_t          signed_len = 0;
    uint8_t *       verify_buf = NULL;
    size_t          verify_len = 0;
    rnp_result_t    res;

    res = rnp_input_from_memory(
      &input, (const uint8_t *) THREAD_PAYLOAD, strlen(THREAD_PAYLOAD), false);
    if (!res) {
        res = rnp_output_to_memory(&output, 0);
    }
    if (!res) {
        res = rnp_op_sign_create(&sign, ffi, input, output);
    }
    if (!res) {
        res = rnp_op_sign_add_signature(sign, key, NULL);
    }
    if (!res) {
        res = rnp_op_sign_execute(sign);
    }
    if (!res) {
        res = rnp_output_memory_get_buf(output, &signed_buf, &signed_len, true);
    }
    rnp_op_sign_destroy(sign);
    rnp_input_destroy(input);
    rnp_output_destroy(output);
    if (res) {
        rnp_buffer_destroy(signed_buf);
        return res;
    }

    input = NULL;
    output = NULL;
    res = rnp_input_from_memory(&input, signed_buf, signed_len, false);
    if (!res) {
        res = rnp_output_to_memory(&output, 0);
    }
    if (!res) {
        res = rnp_op_verify_create(&verify, ffi, input, output);
    }
    if (!res) {
        res = rnp_op_verify_execute(verify);
    }
    if (!res) {
        res = rnp_output_memory_get_buf(output, &verify_buf, &verify_len, true);
    }
    rnp_op_verify_destroy(verify);
    rnp_input_destroy(input);
    rnp_output_destroy(output);
    rnp_buffer_destroy(signed_buf);
    if (res) {
        rnp_buffer_destroy(verify_buf);
        return res;
    }
    if ((verify_len != strlen(THREAD_PAYLOAD)) ||
        memcmp(verify_buf, THREAD_PAYLOAD, verify_len)) {
        res = RNP_ERROR_GENERIC;
    }
    rnp_buffer_destroy(verify_buf);
    return res;
}

static rnp_result_t
thread_symmetric_roundtrip(rnp_ffi_t ffi)
{
    rnp_input_t      input = NULL;
    rnp_output_t     output = NULL;
    rnp_op_encrypt_t enc = NULL;
    uint8_t *        enc_buf = NULL;
    size_t           enc_len = 0;
    uint8_t *        dec_buf = NULL;
    size_t           dec_len = 0;
    rnp_result_t     res;

    res = rnp_input_from_memory(
      &input, (const uint8_t *) THREAD_PAYLOAD, strlen(THREAD_PAYLOAD), false);
    if (!res) {
        res = rnp_output_to_memory(&output, 0);
    }
    if (!res) {
        res = rnp_op_encrypt_create(&enc, ffi, input, output);
    }
    if (!res) {
        res = rnp_op_encrypt_add_password(enc, THREAD_PASSWORD, NULL, 0, NULL);
    }
    if (!res) {
        res = rnp_op_encrypt_execute(enc);
    }
    if (!res) {
        res = rnp_output_memory_get_buf(output, &enc_buf, &enc_len, true);
    }
    rnp_op_encrypt_destroy(enc);
    rnp_input_destroy(input);
    rnp_output_destroy(output);
    if (res) {
        rnp_buffer_destroy(enc_buf);
        return res;
    }

    input = NULL;
    output = NULL;
    res = rnp_input_from_memory(&input, enc_buf, enc_len, false);
    if (!res) {
        res = rnp_output_to_memory(&output, 0);
    }
    if (!res) {
        res = rnp_decrypt(ffi, input, output);
    }
    if (!res) {
        res = rnp_output_memory_get_buf(output, &dec_buf, &dec_len, true);
    }
    rnp_input_destroy(input);
    rnp_output_destroy(output);
    rnp_buffer_destroy(enc_buf);
    if (res) {
        rnp_buffer_destroy(dec_buf);
        return res;
    }
    if ((dec_len != strlen(THREAD_PAYLOAD)) || memcmp(dec_buf, THREAD_PAYLOAD, dec_len)) {
        res = RNP_ERROR_GENERIC;
    }
    rnp_buffer_destroy(dec_buf);
    return res;
}

static void
thread_batch_callback(size_t index, rnp_result_t status, const char *json, void *userdata)
{
    (void) index;
    auto *statuses = static_cast<std::vector<rnp_result_t> *>(userdata);
    statuses->push_back((json && *json) ? status : RNP_ERROR_GENERIC);
}

static rnp_result_t
thread_batch_verify(rnp_ffi_t ffi, rnp_key_handle_t key)
{
    rnp_input_t   input = NULL;
    rnp_output_t  output = NULL;
    rnp_op_sign_t sign = NULL;
    rnp_result_t  res;
    uint8_t *     signed_buf = NULL;
    size_t        signed_len = 0;

    res = rnp_input_from_memory(
      &input, (const uint8_t *) THREAD_PAYLOAD, strlen(THREAD_PAYLOAD), false);
    if (!res) {
        res = rnp_output_to_memory(&output, 0);
    }
    if (!res) {
        res = rnp_op_sign_detached_create(&sign, ffi, input, output);
    }
    if (!res) {
        res = rnp_op_sign_set_hash(sign, "SHA256");
    }
    if (!res) {
        res = rnp_op_sign_add_signature(sign, key, NULL);
    }
    if (!res) {
        res = rnp_op_sign_execute(sign);
    }
    if (!res) {
        res = rnp_output_memory_get_buf(output, &signed_buf, &signed_len, true);
    }
    rnp_op_sign_destroy(sign);
    rnp_input_destroy(input);
    rnp_output_destroy(output);
    if (res) {
        rnp_buffer_destroy(signed_buf);
        return res;
    }

    static const uint8_t      malformed[] = {0xc2, 0x06, 0x04, 0x00, 0x01, 0x08, 0x00, 0x0f};
    const uint8_t *           sigs[] = {signed_buf, malformed};
    const size_t              lens[] = {signed_len, sizeof(malformed)};
    std::vector<rnp_result_t> statuses;
    res = rnp_verify_detached_batch(ffi,
                                    (const uint8_t *) THREAD_PAYLOAD,
                                    strlen(THREAD_PAYLOAD),
                                    sigs,
                                    lens,
                                    2,
                                    thread_batch_callback,
                                    &statuses);
    rnp_buffer_destroy(signed_buf);
    if (res) {
        return res;
    }
    if ((statuses.size() != 2) || (statuses[0] != RNP_SUCCESS) ||
        (statuses[1] == RNP_SUCCESS)) {
        return RNP_ERROR_GENERIC;
    }
    return RNP_SUCCESS;
}

static rnp_result_t
thread_ffi_worker(unsigned id, unsigned iterations)
{
    for (unsigned iter = 0; iter < iterations; iter++) {
        rnp_ffi_t    ffi = NULL;
        rnp_result_t res = rnp_ffi_create(&ffi, "GPG", "GPG");
        if (res) {
            return res;
        }
        const char *ver = rnp_backend_version();
        if (!ver || !ver[0] || !rnp_backend_string()[0]) {
            rnp_ffi_destroy(ffi);
            return RNP_ERROR_GENERIC;
        }
        res = rnp_ffi_set_pass_provider(
          ffi, ffi_string_password_provider, (void *) THREAD_PASSWORD);
        if (res) {
            rnp_ffi_destroy(ffi);
            return res;
        }

        char userid[64];
        snprintf(userid, sizeof(userid), "thread-%u-%u", id, iter);
        std::string json = std::string("{\"primary\":{\"type\":\"ECDSA\",\"curve\":\"NIST "
                                       "P-256\",\"userid\":\"") +
                           userid + "\",\"usage\":[\"sign\"]}}";
        char *results = NULL;
        res = rnp_generate_key_json(ffi, json.c_str(), &results);
        rnp_buffer_destroy(results);
        if (res) {
            rnp_ffi_destroy(ffi);
            return res;
        }

        rnp_key_handle_t key = NULL;
        res = rnp_locate_key(ffi, "userid", userid, &key);
        if (!res && !key) {
            res = RNP_ERROR_GENERIC;
        }
        if (!res) {
            res = thread_sign_verify(ffi, key);
        }
        if (!res) {
            res = thread_batch_verify(ffi, key);
        }
        if (!res) {
            res = thread_symmetric_roundtrip(ffi);
        }
        rnp_key_handle_destroy(key);
        rnp_ffi_destroy(ffi);
        if (res) {
            return res;
        }
    }
    return RNP_SUCCESS;
}

TEST_F(rnp_tests, test_multithread_independent_ffi_contexts)
{
    const unsigned           threads = 4;
    const unsigned           iterations = 2;
    std::atomic<unsigned>    failures(0);
    std::vector<std::thread> workers;
    for (unsigned i = 0; i < threads; i++) {
        workers.emplace_back([i, iterations, &failures]() {
            try {
                if (thread_ffi_worker(i, iterations) != RNP_SUCCESS) {
                    failures++;
                }
            } catch (...) {
                failures++;
            }
        });
    }
    for (auto &worker : workers) {
        worker.join();
    }
    ASSERT_EQ(failures.load(), 0u);
}

TEST_F(rnp_tests, test_multithread_logging_and_backend_version)
{
    const unsigned           threads = 8;
    const unsigned           iterations = 2000;
    std::atomic<unsigned>    failures(0);
    std::vector<std::thread> workers;
    /* force the concurrent lazy lookup of RNP_LOG_CONSOLE */
    set_rnp_log_switch(-1);
    for (unsigned i = 0; i < threads; i++) {
        workers.emplace_back([i, iterations, &failures]() {
            try {
                for (unsigned iter = 0; iter < iterations; iter++) {
                    const char *ver = rnp_backend_version();
                    if (!ver || !ver[0] || !rnp_backend_string()[0]) {
                        failures++;
                        break;
                    }
                    set_rnp_log_switch(((iter + i) & 1) ? 1 : 0);
                    (void) rnp_log_switch();
                    if ((iter % 3) == 0) {
                        rnp_log_stop();
                        (void) rnp_log_switch();
                        rnp_log_continue();
                    }
                }
            } catch (...) {
                failures++;
            }
        });
    }
    for (auto &worker : workers) {
        worker.join();
    }
    reset_rnp_log_switch();
    ASSERT_EQ(failures.load(), 0u);
}
