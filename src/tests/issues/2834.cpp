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
 * OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF
 * THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

#include <rnp/rnp.h>
#include "../rnp_tests.h"
#include "../support.h"
#include "librepgp/stream-common.h"
#include "librepgp/stream-packet.h"
#include "librepgp/stream-ctx.h"
#include "librepgp/stream-write.h"
#include "ffi-priv-types.h"

#include <algorithm>
#include <atomic>
#include <cstdlib>
#include <cstring>
#include <string>
#include <thread>
#include <vector>

/* Issue #2834: the decryption path tries the available secret keys against a hidden
 * recipient (an all-zero v3 key ID or an anonymous v6 PKESK) concurrently, using the
 * thread pool configured through rnp_ffi_set_max_threads() or RNP_THREADS. The
 * calling thread still performs key unlocking and the password provider, and the
 * result must not depend on the pool size. */

namespace {

class ScopedEnv {
  public:
    explicit ScopedEnv(const char *name) : name_(name)
    {
        const char *value = getenv(name);
        if (value) {
            had_ = true;
            value_ = value;
        }
    }
    ~ScopedEnv()
    {
        if (had_) {
            setenv(name_.c_str(), value_.c_str(), 1);
        } else {
            unsetenv(name_.c_str());
        }
    }

  private:
    std::string name_;
    std::string value_;
    bool        had_{false};
};

size_t
default_thread_count()
{
    unsigned hw = std::thread::hardware_concurrency();
    if (hw <= 1) {
        return 1;
    }
    return std::min<size_t>(hw, RNP_MAX_THREADS_LIMIT);
}

void
generate_key(rnp_ffi_t          ffi,
             const std::string &uid,
             rnp_key_handle_t & primary,
             const char *       password = nullptr)
{
    rnp_op_generate_t gen = NULL;
    assert_rnp_success(rnp_op_generate_create(&gen, ffi, "ECDSA"));
    assert_rnp_success(rnp_op_generate_set_curve(gen, "NIST P-256"));
    assert_rnp_success(rnp_op_generate_set_userid(gen, uid.c_str()));
    if (password) {
        assert_rnp_success(rnp_op_generate_set_protection_password(gen, password));
        assert_rnp_success(rnp_op_generate_set_protection_cipher(gen, "AES256"));
        assert_rnp_success(rnp_op_generate_set_protection_hash(gen, "SHA256"));
        assert_rnp_success(rnp_op_generate_set_protection_iterations(gen, 12));
    }
    assert_rnp_success(rnp_op_generate_execute(gen));
    assert_rnp_success(rnp_op_generate_get_key(gen, &primary));
    assert_non_null(primary);
    assert_rnp_success(rnp_op_generate_destroy(gen));

    assert_rnp_success(rnp_op_generate_subkey_create(&gen, ffi, primary, "ECDH"));
    assert_rnp_success(rnp_op_generate_set_curve(gen, "NIST P-256"));
    if (password) {
        assert_rnp_success(rnp_op_generate_set_protection_password(gen, password));
        assert_rnp_success(rnp_op_generate_set_protection_cipher(gen, "AES256"));
        assert_rnp_success(rnp_op_generate_set_protection_hash(gen, "SHA256"));
        assert_rnp_success(rnp_op_generate_set_protection_iterations(gen, 12));
    }
    assert_rnp_success(rnp_op_generate_execute(gen));
    rnp_key_handle_t sub = NULL;
    assert_rnp_success(rnp_op_generate_get_key(gen, &sub));
    assert_non_null(sub);
    assert_rnp_success(rnp_key_handle_destroy(sub));
    assert_rnp_success(rnp_op_generate_destroy(gen));
}

void
encryption_subkey_keyid(rnp_key_handle_t primary, std::string &keyid)
{
    rnp_key_handle_t sub = NULL;
    assert_rnp_success(rnp_key_get_subkey_at(primary, 0, &sub));
    assert_non_null(sub);
    char *buf = NULL;
    assert_rnp_success(rnp_key_get_keyid(sub, &buf));
    assert_non_null(buf);
    keyid = buf;
    rnp_buffer_destroy(buf);
    assert_rnp_success(rnp_key_handle_destroy(sub));
}

/* Encrypt to the recipient, then turn the first PKESK into a hidden-recipient one:
 * zero the Key ID of a v3 PKESK, or clear the fingerprint of a v6 PKESK. */
void
encrypt_hidden(rnp_ffi_t             ffi,
               rnp_key_handle_t      recipient,
               const std::string &   plaintext,
               std::vector<uint8_t> &msg)
{
    rnp_input_t      input = NULL;
    rnp_output_t     output = NULL;
    rnp_op_encrypt_t op = NULL;
    assert_rnp_success(rnp_input_from_memory(
      &input, (const uint8_t *) plaintext.data(), plaintext.size(), false));
    assert_rnp_success(rnp_output_to_memory(&output, 0));
    assert_rnp_success(rnp_op_encrypt_create(&op, ffi, input, output));
    assert_rnp_success(rnp_op_encrypt_add_recipient(op, recipient));
    assert_rnp_success(rnp_op_encrypt_execute(op));
    assert_rnp_success(rnp_op_encrypt_destroy(op));
    assert_rnp_success(rnp_input_destroy(input));

    uint8_t *buf = NULL;
    size_t   len = 0;
    assert_rnp_success(rnp_output_memory_get_buf(output, &buf, &len, true));
    msg.assign(buf, buf + len);
    rnp_buffer_destroy(buf);
    assert_rnp_success(rnp_output_destroy(output));

    pgp_source_t src{};
    assert_rnp_success(init_mem_src(&src, msg.data(), msg.size(), false));
    pgp_pk_sesskey_t pkesk;
    assert_rnp_success(pkesk.parse(src));
    size_t consumed = src.readb;
    src.close();

    if (pkesk.version == PGP_PKSK_V3) {
        pkesk.key_id = pgp::KeyID{};
    } else {
#if defined(ENABLE_CRYPTO_REFRESH)
        pkesk.fp = pgp::Fingerprint();
#endif
    }

    pgp_dest_t dst{};
    assert_rnp_success(init_mem_dest(&dst, NULL, 0));
    pkesk.write(dst);
    const uint8_t *packet = (const uint8_t *) mem_dest_get_memory(&dst);
    assert_non_null(packet);
    std::vector<uint8_t> res(packet, packet + dst.writeb);
    dst_close(&dst, true);
    res.insert(res.end(), msg.begin() + consumed, msg.end());
    msg.swap(res);
}

void
decrypt_hidden(rnp_ffi_t                   ffi,
               const std::vector<uint8_t> &msg,
               const std::string &         plaintext,
               std::string *               used_keyid = nullptr)
{
    rnp_input_t     input = NULL;
    rnp_output_t    output = NULL;
    rnp_op_verify_t verify = NULL;
    assert_rnp_success(rnp_input_from_memory(&input, msg.data(), msg.size(), false));
    assert_rnp_success(rnp_output_to_memory(&output, 0));
    assert_rnp_success(rnp_op_verify_create(&verify, ffi, input, output));
    assert_rnp_success(rnp_op_verify_set_flags(verify, RNP_VERIFY_ALLOW_HIDDEN_RECIPIENT));
    assert_rnp_success(rnp_op_verify_execute(verify));

    uint8_t *buf = NULL;
    size_t   len = 0;
    assert_rnp_success(rnp_output_memory_get_buf(output, &buf, &len, true));
    assert_int_equal(len, plaintext.size());
    assert_memory_equal(buf, plaintext.data(), len);
    rnp_buffer_destroy(buf);

    if (used_keyid) {
        rnp_recipient_handle_t recipient = NULL;
        assert_rnp_success(rnp_op_verify_get_used_recipient(verify, &recipient));
        assert_non_null(recipient);
        char *keyid = NULL;
        assert_rnp_success(rnp_recipient_get_keyid(recipient, &keyid));
        assert_non_null(keyid);
        *used_keyid = keyid;
        rnp_buffer_destroy(keyid);
    }

    assert_rnp_success(rnp_op_verify_destroy(verify));
    assert_rnp_success(rnp_input_destroy(input));
    assert_rnp_success(rnp_output_destroy(output));
}

struct password_provider_ctx {
    std::thread::id     main_thread;
    const char *        password;
    std::atomic<size_t> calls;
    std::atomic<bool>   wrong_thread;

    password_provider_ctx(std::thread::id main, const char *pass)
        : main_thread(main), password(pass), calls(0), wrong_thread(false)
    {
    }
};

bool
checked_password_provider(rnp_ffi_t        ffi,
                          void *           app_ctx,
                          rnp_key_handle_t key,
                          const char *     pgp_context,
                          char *           buf,
                          size_t           buf_len)
{
    (void) ffi;
    (void) key;
    (void) pgp_context;
    auto *ctx = static_cast<password_provider_ctx *>(app_ctx);
    if (std::this_thread::get_id() != ctx->main_thread) {
        ctx->wrong_thread = true;
    }
    ctx->calls++;
    size_t len = strlen(ctx->password);
    if (len >= buf_len) {
        return false;
    }
    memcpy(buf, ctx->password, len + 1);
    return true;
}

struct key_provider_thread_ctx {
    const rnp::KeyProvider *inner;
    std::thread::id         main_thread;
    std::atomic<size_t>     calls;
    std::atomic<bool>       wrong_thread;

    explicit key_provider_thread_ctx(const rnp::KeyProvider *provider)
        : inner(provider), main_thread(std::this_thread::get_id()), calls(0),
          wrong_thread(false)
    {
    }
};

rnp::Key *
checking_key_provider(const pgp_key_request_ctx_t *ctx, void *userdata)
{
    auto *state = static_cast<key_provider_thread_ctx *>(userdata);
    if (std::this_thread::get_id() != state->main_thread) {
        state->wrong_thread = true;
    }
    state->calls++;
    return state->inner->callback(ctx, state->inner->userdata);
}

} // namespace

TEST_F(rnp_tests, test_issue_2834_max_threads_config)
{
    ScopedEnv env("RNP_THREADS");
    unsetenv("RNP_THREADS");

    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    size_t max_threads = 0;
    assert_rnp_success(rnp_ffi_get_max_threads(ffi, &max_threads));
    assert_int_equal(max_threads, default_thread_count());

    assert_rnp_failure(rnp_ffi_get_max_threads(ffi, NULL));
    assert_rnp_failure(rnp_ffi_get_max_threads(NULL, &max_threads));
    assert_rnp_failure(rnp_ffi_set_max_threads(NULL, 2));

    assert_rnp_success(rnp_ffi_set_max_threads(ffi, 0));
    assert_rnp_success(rnp_ffi_get_max_threads(ffi, &max_threads));
    assert_int_equal(max_threads, 1);
    assert_rnp_success(rnp_ffi_set_max_threads(ffi, 1));
    assert_rnp_success(rnp_ffi_get_max_threads(ffi, &max_threads));
    assert_int_equal(max_threads, 1);
    assert_rnp_success(rnp_ffi_set_max_threads(ffi, 3));
    assert_rnp_success(rnp_ffi_get_max_threads(ffi, &max_threads));
    assert_int_equal(max_threads, 3);
    assert_rnp_success(rnp_ffi_set_max_threads(ffi, RNP_MAX_THREADS_LIMIT + 10));
    assert_rnp_success(rnp_ffi_get_max_threads(ffi, &max_threads));
    assert_int_equal(max_threads, RNP_MAX_THREADS_LIMIT);
    assert_rnp_success(rnp_ffi_destroy(ffi));

    /* RNP_THREADS supplies the initial value */
    setenv("RNP_THREADS", "3", 1);
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(rnp_ffi_get_max_threads(ffi, &max_threads));
    assert_int_equal(max_threads, 3);
    /* the FFI setter overrides the environment for this context */
    assert_rnp_success(rnp_ffi_set_max_threads(ffi, 5));
    assert_rnp_success(rnp_ffi_get_max_threads(ffi, &max_threads));
    assert_int_equal(max_threads, 5);
    assert_rnp_success(rnp_ffi_destroy(ffi));

    setenv("RNP_THREADS", "0", 1);
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(rnp_ffi_get_max_threads(ffi, &max_threads));
    assert_int_equal(max_threads, 1);
    assert_rnp_success(rnp_ffi_destroy(ffi));

    setenv("RNP_THREADS", "1", 1);
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(rnp_ffi_get_max_threads(ffi, &max_threads));
    assert_int_equal(max_threads, 1);
    assert_rnp_success(rnp_ffi_destroy(ffi));

    setenv("RNP_THREADS", "999", 1);
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(rnp_ffi_get_max_threads(ffi, &max_threads));
    assert_int_equal(max_threads, RNP_MAX_THREADS_LIMIT);
    assert_rnp_success(rnp_ffi_destroy(ffi));

    /* invalid values are ignored and the default is used */
    setenv("RNP_THREADS", "not-a-number", 1);
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(rnp_ffi_get_max_threads(ffi, &max_threads));
    assert_int_equal(max_threads, default_thread_count());
    assert_rnp_success(rnp_ffi_destroy(ffi));
}

/* Hidden recipient decryption with several candidate secret keys, where the
 * matching key is not the first in the key ring, under the default parallel pool,
 * a smaller pool and the serial fallback. */
TEST_F(rnp_tests, test_multithread_hidden_recipient_decryption)
{
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));

    const size_t                  count = 6;
    std::vector<rnp_key_handle_t> keys;
    for (size_t i = 0; i < count; i++) {
        rnp_key_handle_t key = NULL;
        generate_key(ffi, "hidden-" + std::to_string(i), key);
        keys.push_back(key);
    }
    rnp_key_handle_t target = keys.back();
    std::string      target_keyid;
    encryption_subkey_keyid(target, target_keyid);

    const std::string    plaintext = "hidden recipient concurrent decryption";
    std::vector<uint8_t> msg;
    encrypt_hidden(ffi, target, plaintext, msg);

    for (size_t threads : {size_t(4), size_t(2), size_t(1)}) {
        assert_rnp_success(rnp_ffi_set_max_threads(ffi, threads));
        std::string used;
        decrypt_hidden(ffi, msg, plaintext, &used);
        assert_string_equal(used.c_str(), target_keyid.c_str());
        assert_true(used != "0000000000000000");
    }

    for (auto *key : keys) {
        assert_rnp_success(rnp_key_handle_destroy(key));
    }
    assert_rnp_success(rnp_ffi_destroy(ffi));
}

/* The password provider is only called from the calling thread: candidate keys are
 * unlocked there before their trial decryptions run concurrently. */
TEST_F(rnp_tests, test_multithread_hidden_recipient_password_provider)
{
    ScopedEnv env("RNP_THREADS");
    unsetenv("RNP_THREADS");

    const char *password = "hidden decrypt password";
    rnp_ffi_t   ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(rnp_ffi_set_max_threads(ffi, 4));

    /* the password provider is also used to unlock the primary key while the
     * protected encryption subkey is generated */
    password_provider_ctx prov(std::this_thread::get_id(), password);
    assert_rnp_success(rnp_ffi_set_pass_provider(ffi, checked_password_provider, &prov));

    const size_t                  count = 5;
    std::vector<rnp_key_handle_t> keys;
    for (size_t i = 0; i < count; i++) {
        rnp_key_handle_t key = NULL;
        generate_key(ffi, "protected-hidden-" + std::to_string(i), key, password);
        keys.push_back(key);
    }
    rnp_key_handle_t target = keys.back();
    std::string      target_keyid;
    encryption_subkey_keyid(target, target_keyid);
    const std::string    plaintext = "protected hidden recipient decryption";
    std::vector<uint8_t> msg;
    encrypt_hidden(ffi, target, plaintext, msg);

    prov.calls = 0;
    prov.wrong_thread = false;

    std::string used;
    decrypt_hidden(ffi, msg, plaintext, &used);
    assert_string_equal(used.c_str(), target_keyid.c_str());
    assert_int_equal(prov.calls.load(), count);
    assert_false(prov.wrong_thread.load());

    /* the serial path unlocks and prompts in the same way */
    prov.calls = 0;
    assert_rnp_success(rnp_ffi_set_max_threads(ffi, 1));
    used.clear();
    decrypt_hidden(ffi, msg, plaintext, &used);
    assert_string_equal(used.c_str(), target_keyid.c_str());
    assert_int_equal(prov.calls.load(), count);
    assert_false(prov.wrong_thread.load());

    for (auto *key : keys) {
        assert_rnp_success(rnp_key_handle_destroy(key));
    }
    assert_rnp_success(rnp_ffi_destroy(ffi));
}

#if defined(ENABLE_CRYPTO_REFRESH)
/* Anonymous v6 PKESK (no fingerprint): the sample key is imported after several
 * generated keys, so it is not the first candidate key in the ring. */
TEST_F(rnp_tests, test_multithread_hidden_recipient_v6_anonymous)
{
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(rnp_ffi_set_max_threads(ffi, 4));

    const size_t                  count = 4;
    std::vector<rnp_key_handle_t> keys;
    for (size_t i = 0; i < count; i++) {
        rnp_key_handle_t key = NULL;
        generate_key(ffi, "anon-" + std::to_string(i), key);
        keys.push_back(key);
    }
    assert_true(import_all_keys(ffi, "data/test_messages/pkeskv6-ecdh/seckey.asc"));

    rnp_input_t input = NULL;
    assert_rnp_success(
      rnp_input_from_path(&input, "data/test_messages/pkeskv6-ecdh/seipdv2-anon.asc"));
    rnp_output_t output = NULL;
    assert_rnp_success(rnp_output_to_memory(&output, 0));
    rnp_op_verify_t verify = NULL;
    assert_rnp_success(rnp_op_verify_create(&verify, ffi, input, output));
    assert_rnp_success(rnp_op_verify_set_flags(verify, RNP_VERIFY_ALLOW_HIDDEN_RECIPIENT));
    assert_rnp_success(rnp_op_verify_execute(verify));

    uint8_t *buf = NULL;
    size_t   len = 0;
    assert_rnp_success(rnp_output_memory_get_buf(output, &buf, &len, true));
    const std::string plaintext = "hello from deltachat core";
    assert_int_equal(len, plaintext.size());
    assert_memory_equal(buf, plaintext.data(), len);
    rnp_buffer_destroy(buf);

    assert_rnp_success(rnp_op_verify_destroy(verify));
    assert_rnp_success(rnp_input_destroy(input));
    assert_rnp_success(rnp_output_destroy(output));
    for (auto *key : keys) {
        assert_rnp_success(rnp_key_handle_destroy(key));
    }
    assert_rnp_success(rnp_ffi_destroy(ffi));
}
#endif

/* Policy findings are produced both by the calling thread (cipher decryption in
 * encrypted_commit_session_key) and by the concurrent hidden-recipient trial workers
 * (public-key decryption checks). All of them must be recorded safely. */
TEST_F(rnp_tests, test_multithread_hidden_recipient_policy_findings)
{
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(rnp_ffi_set_max_threads(ffi, 4));

    const size_t                  count = 8;
    std::vector<rnp_key_handle_t> keys;
    for (size_t i = 0; i < count; i++) {
        rnp_key_handle_t key = NULL;
        generate_key(ffi, "findings-hidden-" + std::to_string(i), key);
        keys.push_back(key);
    }
    /* the first candidate decrypts, so the calling thread commits while other workers
     * are still evaluating their candidates */
    rnp_key_handle_t target = keys.front();

    const std::string    plaintext = "hidden recipient policy findings";
    std::vector<uint8_t> msg;
    encrypt_hidden(ffi, target, plaintext, msg);

    const char *policy =
      "{\"version\":2,\"rules\":["
      "{\"type\":\"cipher\",\"action\":\"decrypt\",\"verdict\":\"warn\"},"
      "{\"type\":\"public-key\",\"algorithm\":\"ECDH\",\"action\":\"decrypt\","
      "\"verdict\":\"warn\"}]}";
    char *err = NULL;
    assert_rnp_success(rnp_load_security_policy_json(
      ffi, policy, RNP_SECURITY_ORIGIN_POLICY_FILE, "findings.json", &err));
    assert_null(err);

    for (int iter = 0; iter < 10; iter++) {
        rnp_input_t     input = NULL;
        rnp_output_t    output = NULL;
        rnp_op_verify_t verify = NULL;
        assert_rnp_success(rnp_input_from_memory(&input, msg.data(), msg.size(), false));
        assert_rnp_success(rnp_output_to_memory(&output, 0));
        assert_rnp_success(rnp_op_verify_create(&verify, ffi, input, output));
        assert_rnp_success(rnp_op_verify_set_flags(verify, RNP_VERIFY_ALLOW_HIDDEN_RECIPIENT));
        assert_rnp_success(rnp_op_verify_execute(verify));

        uint8_t *buf = NULL;
        size_t   len = 0;
        assert_rnp_success(rnp_output_memory_get_buf(output, &buf, &len, true));
        assert_int_equal(len, plaintext.size());
        assert_memory_equal(buf, plaintext.data(), len);
        rnp_buffer_destroy(buf);

        size_t findings = 0;
        assert_rnp_success(rnp_op_verify_get_findings_count(verify, &findings));
        EXPECT_EQ(findings, 2u);
        size_t symmetric = 0;
        size_t public_key = 0;
        for (size_t i = 0; i < findings; i++) {
            char *type = NULL;
            char *verdict = NULL;
            assert_rnp_success(rnp_op_verify_get_finding_at(
              verify, i, &type, NULL, NULL, &verdict, NULL, NULL, NULL));
            if (type && verdict && !strcmp(verdict, "warn")) {
                if (!strcmp(type, "symmetric")) {
                    symmetric++;
                } else if (!strcmp(type, "public-key")) {
                    public_key++;
                }
            }
            rnp_buffer_destroy(type);
            rnp_buffer_destroy(verdict);
        }
        EXPECT_EQ(symmetric, 1u);
        EXPECT_EQ(public_key, 1u);

        assert_rnp_success(rnp_op_verify_destroy(verify));
        assert_rnp_success(rnp_input_destroy(input));
        assert_rnp_success(rnp_output_destroy(output));
    }

    for (auto *key : keys) {
        assert_rnp_success(rnp_key_handle_destroy(key));
    }
    assert_rnp_success(rnp_ffi_destroy(ffi));
}

/* PKESK preparation runs on worker threads, but recipient key resolution (which may
 * invoke the key provider and validate key state) must stay on the calling thread. */
TEST_F(rnp_tests, test_multithread_pkesk_prepare_calling_thread_provider)
{
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(rnp_ffi_set_max_threads(ffi, 4));

    const size_t                  count = 6;
    std::vector<rnp_key_handle_t> keys;
    for (size_t i = 0; i < count; i++) {
        rnp_key_handle_t key = NULL;
        generate_key(ffi, "provider-thread-" + std::to_string(i), key);
        keys.push_back(key);
    }

    key_provider_thread_ctx prov_state(&ffi->key_provider);
    rnp::KeyProvider        provider(checking_key_provider, &prov_state);
    pgp_password_provider_t password_provider;
    rnp_ctx_t               ctx(ffi->context, provider, password_provider);
    ctx.max_threads = 4;
    ctx.ealg = PGP_SA_AES_256;
    ctx.ealg_explicit = true;
    for (auto *key : keys) {
        /* unresolved primary keys: the worker path would have to look up the
         * encryption subkey through the key provider */
        assert_non_null(key->pub);
        ctx.recipients.push_back(key->pub);
    }

    const char * msg = "PKESK preparation provider thread test";
    pgp_source_t src = {};
    assert_rnp_success(init_mem_src(&src, msg, strlen(msg), false));
    pgp_dest_t dst = {};
    assert_rnp_success(init_mem_dest(&dst, NULL, 0));
    rnp_result_t ret = rnp_encrypt_sign_src(ctx, src, dst);
    assert_rnp_success(ret);
    assert_true(dst.writeb > 0);
    /* key resolution did query the provider, but only on the calling thread */
    assert_true(prov_state.calls.load() > 0);
    assert_false(prov_state.wrong_thread.load());

    dst_close(&dst, true);
    src.close();
    for (auto *key : keys) {
        assert_rnp_success(rnp_key_handle_destroy(key));
    }
    assert_rnp_success(rnp_ffi_destroy(ffi));
}
