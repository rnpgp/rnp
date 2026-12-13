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
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS ``AS IS''
 * AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE
 * LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */

#include "../rnp_tests.h"
#include "../support.h"
#include <string>
#include <vector>

/* Issue #1168: the armored export flushed the armor tail to the underlying
 * destination during the finish, but dropped the result, so a failed write was
 * reported as a successful export of truncated data. */
TEST_F(rnp_tests, test_1168_key_export_armor_flush_failure)
{
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_true(import_pub_keys(ffi, "data/test_key_validity/alice-pub.asc"));

    rnp_key_handle_t key = NULL;
    assert_rnp_success(rnp_locate_key(ffi, "userid", "Alice <alice@rnp>", &key));

    /* the armor header alone needs more than 16 bytes, so the write fails long
     * before the key material is flushed */
    rnp_output_t output = NULL;
    assert_rnp_success(rnp_output_to_memory(&output, 16));
    assert_int_equal(
      rnp_key_export(key, output, RNP_KEY_EXPORT_PUBLIC | RNP_KEY_EXPORT_ARMORED),
      RNP_ERROR_WRITE);
    assert_rnp_success(rnp_output_destroy(output));

    /* the same export must succeed when the destination is not limited */
    assert_rnp_success(rnp_output_to_memory(&output, 0));
    assert_rnp_success(
      rnp_key_export(key, output, RNP_KEY_EXPORT_PUBLIC | RNP_KEY_EXPORT_ARMORED));
    uint8_t *buf = NULL;
    size_t   len = 0;
    assert_rnp_success(rnp_output_memory_get_buf(output, &buf, &len, false));
    assert_non_null(buf);
    const std::string armor(reinterpret_cast<const char *>(buf), len);
    assert_true(armor.find("-----BEGIN PGP PUBLIC KEY BLOCK-----") != std::string::npos);
    assert_true(armor.find("-----END PGP PUBLIC KEY BLOCK-----") != std::string::npos);

    assert_rnp_success(rnp_output_destroy(output));

    /* the armored export of a signature fails the same way */
    rnp_uid_handle_t       uid = NULL;
    rnp_signature_handle_t sig = NULL;
    assert_rnp_success(rnp_key_get_uid_handle_at(key, 0, &uid));
    assert_rnp_success(rnp_uid_get_signature_at(uid, 0, &sig));
    assert_rnp_success(rnp_output_to_memory(&output, 16));
    assert_int_equal(rnp_signature_export(sig, output, RNP_KEY_EXPORT_ARMORED),
                     RNP_ERROR_WRITE);
    assert_rnp_success(rnp_output_destroy(output));
    /* control: it succeeds when the destination is not limited */
    assert_rnp_success(rnp_output_to_memory(&output, 0));
    assert_rnp_success(rnp_signature_export(sig, output, RNP_KEY_EXPORT_ARMORED));
    assert_rnp_success(rnp_output_memory_get_buf(output, &buf, &len, false));
    const std::string sigarmor(reinterpret_cast<const char *>(buf), len);
    assert_true(sigarmor.find("-----BEGIN PGP SIGNATURE-----") != std::string::npos);
    assert_rnp_success(rnp_output_destroy(output));
    assert_rnp_success(rnp_signature_handle_destroy(sig));
    assert_rnp_success(rnp_uid_handle_destroy(uid));

    assert_rnp_success(rnp_key_handle_destroy(key));
    rnp_ffi_destroy(ffi);
}
