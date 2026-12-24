/*
 * Copyright (c) 2026 [Ribose Inc].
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
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
 * ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED
 * TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR
 * PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDERS OR CONTRIBUTORS
 * BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */

#include "../rnp_tests.h"
#include "../support.h"
#include <librepgp/stream-packet.h>
#include <string>
#include <vector>

/* Issue #2204: loading must be safe in the default (strict) mode and, with the
 * RNP_LOAD_SAVE_PERMISSIVE flag, additionally tolerate malformed material. The flag
 * must be runtime-selectable on every load entry point (rnp_load_keys, rnp_import_keys,
 * the CLI keyring load). Unknown public key algorithms are skipped in both modes
 * (see issue #2370); malformed packets fail the load only in the strict mode.
 *
 * These tests pin the exact per-mode load/skip semantics for a keyring containing
 * an unknown-algorithm primary key, an unknown-algorithm subkey, and a mixed ring.
 */

static std::vector<uint8_t>
unknown_alg_key_packet(pgp_pkt_type_t tag)
{
    /* build a v4 public/subkey packet with the unknown algorithm and dummy material */
    pgp_packet_body_t body(tag);
    body.add_byte(4);                          /* version */
    body.add_uint32(0x5f3f2e10);               /* creation time */
    body.add_byte(100);                        /* algorithm 100: private/experimental */
    body.add(std::vector<uint8_t>(400, 0xab)); /* dummy key material */

    rnp::MemoryDest dst;
    body.write(dst.dst(), true);
    return dst.to_vector();
}

/* non-fatal helper: load public or secret keys via rnp_load_keys and return the
 * resulting key count */
static bool
load_key_count(const std::vector<uint8_t> &data,
               bool                        secret,
               uint32_t                    extra_flags,
               rnp_result_t *              ret,
               size_t *                    count)
{
    *count = 999;
    rnp_ffi_t ffi = NULL;
    if (rnp_ffi_create(&ffi, "GPG", "GPG")) {
        return false;
    }
    rnp_input_t input = NULL;
    if (rnp_input_from_memory(&input, data.data(), data.size(), false)) {
        rnp_ffi_destroy(ffi);
        return false;
    }
    *ret = rnp_load_keys(ffi,
                         "GPG",
                         input,
                         (secret ? RNP_LOAD_SAVE_SECRET_KEYS : RNP_LOAD_SAVE_PUBLIC_KEYS) |
                           extra_flags);
    bool res = (*ret == RNP_SUCCESS);
    if (res) {
        size_t loaded = 0;
        res = !(secret ? rnp_get_secret_key_count(ffi, &loaded) :
                         rnp_get_public_key_count(ffi, &loaded));
        *count = loaded;
    }
    rnp_input_destroy(input);
    rnp_ffi_destroy(ffi);
    return res;
}

/* Unknown-algorithm primary key in a mixed ring: in both modes the load succeeds,
 * the unsupported key is skipped with its user ids and subkeys, and the remaining
 * keys are loaded. The permissive flag changes nothing here (issue #2370). */
TEST_F(rnp_tests, test_ffi_key_load_unknown_alg_primary_modes)
{
    std::vector<uint8_t> unsup = unknown_alg_key_packet(PGP_PKT_PUBLIC_KEY);
    std::vector<uint8_t> ring = file_to_vec("data/keyrings/1/pubring.gpg");
    assert_false(ring.empty());
    std::vector<uint8_t> mixed = unsup;
    mixed.insert(mixed.end(), ring.begin(), ring.end());

    rnp_result_t ret = RNP_ERROR_GENERIC;
    size_t       baseline = 0;
    size_t       count = 0;

    /* baseline: the good ring alone, strict and permissive modes are equal */
    assert_true(load_key_count(ring, false, 0, &ret, &baseline));
    assert_rnp_success(ret);
    assert_true(load_key_count(ring, false, RNP_LOAD_SAVE_PERMISSIVE, &ret, &count));
    assert_rnp_success(ret);
    assert_int_equal(count, baseline);

    /* mixed ring, strict mode: succeeds, unknown-alg key skipped */
    assert_true(load_key_count(mixed, false, 0, &ret, &count));
    assert_rnp_success(ret);
    assert_int_equal(count, baseline);

    /* mixed ring, permissive mode: exactly the same semantics */
    assert_true(load_key_count(mixed, false, RNP_LOAD_SAVE_PERMISSIVE, &ret, &count));
    assert_rnp_success(ret);
    assert_int_equal(count, baseline);

    /* unknown-algorithm key alone: no keys added in both modes */
    assert_true(load_key_count(unsup, false, 0, &ret, &count));
    assert_rnp_success(ret);
    assert_int_equal(count, 0);
    assert_true(load_key_count(unsup, false, RNP_LOAD_SAVE_PERMISSIVE, &ret, &count));
    assert_rnp_success(ret);
    assert_int_equal(count, 0);

    /* the import path has the same semantics */
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    rnp_input_t input = NULL;
    assert_rnp_success(rnp_input_from_memory(&input, mixed.data(), mixed.size(), false));
    char *results = NULL;
    assert_rnp_success(rnp_import_keys(ffi, input, RNP_LOAD_SAVE_PUBLIC_KEYS, &results));
    assert_non_null(results);
    nlohmann::ordered_json jso = nlohmann::ordered_json::parse(results);
    rnp_buffer_destroy(results);
    assert_true(jso["keys"].size() == baseline);
    rnp_input_destroy(input);
    size_t keycount = 0;
    assert_rnp_success(rnp_get_public_key_count(ffi, &keycount));
    assert_int_equal(keycount, baseline);
    rnp_ffi_destroy(ffi);
}

/* Unknown-algorithm subkey: in both modes the certificate loads without the
 * unsupported subkey, keeping the primary key, user ids and other subkeys. */
TEST_F(rnp_tests, test_ffi_key_load_unknown_alg_subkey_modes)
{
    /* a transferable public key with one valid subkey */
    std::vector<uint8_t> key = file_to_vec("data/test_key_edge_cases/key-eg-4096-pub.pgp");
    assert_false(key.empty());
    std::vector<uint8_t> unsupsub = unknown_alg_key_packet(PGP_PKT_PUBLIC_SUBKEY);
    std::vector<uint8_t> cert = key;
    cert.insert(cert.end(), unsupsub.begin(), unsupsub.end());

    /* baseline: the key alone, strict mode: primary key + one subkey */
    rnp_result_t ret = RNP_ERROR_GENERIC;
    size_t       baseline = 0;
    assert_true(load_key_count(key, false, 0, &ret, &baseline));
    assert_rnp_success(ret);
    assert_int_equal(baseline, 2);

    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));

    auto load_and_check = [&](const std::vector<uint8_t> &data, uint32_t extra_flags) {
        assert_rnp_success(rnp_unload_keys(ffi, RNP_KEY_UNLOAD_PUBLIC));
        rnp_input_t input = NULL;
        assert_rnp_success(rnp_input_from_memory(&input, data.data(), data.size(), false));
        assert_rnp_success(
          rnp_load_keys(ffi, "GPG", input, RNP_LOAD_SAVE_PUBLIC_KEYS | extra_flags));
        rnp_input_destroy(input);
        /* the primary key is there with its valid subkey, the unknown-algorithm
         * subkey was not added */
        rnp_key_handle_t key = NULL;
        assert_rnp_success(rnp_locate_key(ffi, "keyid", "a8f0408eb3369d8e", &key));
        assert_non_null(key);
        size_t subs = 255;
        assert_rnp_success(rnp_key_get_subkey_count(key, &subs));
        assert_int_equal(subs, 1);
        size_t count = 0;
        assert_rnp_success(rnp_get_public_key_count(ffi, &count));
        assert_int_equal(count, baseline);
        rnp_key_handle_destroy(key);
    };

    /* cert with the trailing unknown-algorithm subkey: strict mode */
    load_and_check(cert, 0);
    /* cert with the trailing unknown-algorithm subkey: permissive mode */
    load_and_check(cert, RNP_LOAD_SAVE_PERMISSIVE);

    rnp_ffi_destroy(ffi);

    /* a standalone transferable subkey with the unknown algorithm: skipped in
     * both modes as well */
    size_t count = 0;
    assert_true(load_key_count(unsupsub, false, 0, &ret, &count));
    assert_rnp_success(ret);
    assert_int_equal(count, 0);
    assert_true(load_key_count(unsupsub, false, RNP_LOAD_SAVE_PERMISSIVE, &ret, &count));
    assert_rnp_success(ret);
    assert_int_equal(count, 0);
}

/* Malformed material: in the strict mode rnp_load_keys fails the whole load,
 * in the permissive mode malformed packets are skipped and the good keys load.
 * This is exactly the behavior which RNP_LOAD_SAVE_PERMISSIVE adds on top of
 * the always-on unknown-algorithm handling. */
TEST_F(rnp_tests, test_ffi_load_keys_permissive_malformed)
{
    std::vector<uint8_t> malf = file_to_vec("data/test_key_edge_cases/pubring-malf-cert.pgp");
    assert_false(malf.empty());
    std::vector<uint8_t> malfsec =
      file_to_vec("data/test_key_edge_cases/secring-malf-key1.pgp");
    assert_false(malfsec.empty());
    /* structurally valid secret ring, but the self-signature of the first key is bad */
    std::vector<uint8_t> malfsec0 =
      file_to_vec("data/test_key_edge_cases/secring-malf-key0.pgp");
    assert_false(malfsec0.empty());

    rnp_result_t ret = RNP_SUCCESS;
    size_t       count = 0;

    /* public keyring: strict mode fails with nothing loaded */
    assert_false(load_key_count(malf, false, 0, &ret, &count));
    assert_int_equal(ret, RNP_ERROR_BAD_FORMAT);

    /* public keyring: permissive mode loads the good keys */
    assert_true(load_key_count(malf, false, RNP_LOAD_SAVE_PERMISSIVE, &ret, &count));
    assert_rnp_success(ret);
    assert_int_equal(count, 7);

    /* secret keyring: strict mode fails, permissive mode loads the good keys */
    assert_false(load_key_count(malfsec, true, 0, &ret, &count));
    assert_int_equal(ret, RNP_ERROR_BAD_FORMAT);
    size_t secloaded = 0;
    assert_true(load_key_count(malfsec, true, RNP_LOAD_SAVE_PERMISSIVE, &ret, &secloaded));
    assert_rnp_success(ret);

    /* the permissive secret load picks up exactly the same keys as the
     * permissive import */
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    rnp_input_t input = NULL;
    assert_rnp_success(rnp_input_from_memory(&input, malfsec.data(), malfsec.size(), false));
    assert_rnp_success(
      rnp_import_keys(ffi, input, RNP_LOAD_SAVE_SECRET_KEYS | RNP_LOAD_SAVE_PERMISSIVE, NULL));
    rnp_input_destroy(input);
    size_t secimported = 0;
    assert_rnp_success(rnp_get_secret_key_count(ffi, &secimported));
    assert_int_equal(secloaded, secimported);
    rnp_ffi_destroy(ffi);

    /* a structurally valid ring with an invalid self-signature loads identically
     * in both modes - cryptographic validity is not what the flag is about */
    size_t strictcount = 0;
    assert_true(load_key_count(malfsec0, true, 0, &ret, &strictcount));
    assert_rnp_success(ret);
    assert_true(load_key_count(malfsec0, true, RNP_LOAD_SAVE_PERMISSIVE, &ret, &count));
    assert_rnp_success(ret);
    assert_int_equal(count, strictcount);

    /* the loaded public ring is usable: check the well-known keys */
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(rnp_input_from_memory(&input, malf.data(), malf.size(), false));
    assert_rnp_success(
      rnp_load_keys(ffi, "GPG", input, RNP_LOAD_SAVE_PUBLIC_KEYS | RNP_LOAD_SAVE_PERMISSIVE));
    rnp_input_destroy(input);
    rnp_key_handle_t key = NULL;
    assert_rnp_success(rnp_locate_key(ffi, "keyid", "7bc6709b15c23a4a", &key));
    assert_non_null(key);
    size_t uids = 255;
    assert_rnp_success(rnp_key_get_uid_count(key, &uids));
    assert_int_equal(uids, 3);
    size_t subs = 255;
    assert_rnp_success(rnp_key_get_subkey_count(key, &subs));
    assert_int_equal(subs, 3);
    rnp_key_handle_destroy(key);
    assert_rnp_success(rnp_locate_key(ffi, "keyid", "2fcadf05ffa501bb", &key));
    assert_non_null(key);
    rnp_key_handle_destroy(key);
    rnp_ffi_destroy(ffi);
}

/* The permissive flag must be accepted (and be a no-op on the good data) for the
 * other keystore formats as well. */
TEST_F(rnp_tests, test_ffi_load_keys_permissive_kbx)
{
    std::vector<uint8_t> kbx = file_to_vec("data/test_stream_key_load/g23/pubring.kbx");
    assert_false(kbx.empty());

    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "KBX", "KBX"));
    rnp_input_t input = NULL;
    assert_rnp_success(rnp_input_from_memory(&input, kbx.data(), kbx.size(), false));
    assert_rnp_success(rnp_load_keys(ffi, "KBX", input, RNP_LOAD_SAVE_PUBLIC_KEYS));
    rnp_input_destroy(input);
    size_t baseline = 0;
    assert_rnp_success(rnp_get_public_key_count(ffi, &baseline));
    assert_true(baseline > 0);

    assert_rnp_success(rnp_unload_keys(ffi, RNP_KEY_UNLOAD_PUBLIC));
    assert_rnp_success(rnp_input_from_memory(&input, kbx.data(), kbx.size(), false));
    assert_rnp_success(
      rnp_load_keys(ffi, "KBX", input, RNP_LOAD_SAVE_PUBLIC_KEYS | RNP_LOAD_SAVE_PERMISSIVE));
    rnp_input_destroy(input);
    size_t count = 0;
    assert_rnp_success(rnp_get_public_key_count(ffi, &count));
    assert_int_equal(count, baseline);
    rnp_ffi_destroy(ffi);
}
