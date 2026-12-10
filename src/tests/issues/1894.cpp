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

/* Test for the issue #1894: RNP_KEYSTORE_GPG21 was misleadingly defined in the public
 * rnp.h, while rnp_ffi_create() accepts only GPG, KBX and G10 keystore formats. The
 * define was dropped from the public API, and the GPG21 keystore format is supported by
 * the command-line tools only, as an alias for the KBX pubring + G10 secret keyring. */

TEST_F(rnp_tests, issue_1894_ffi_create_no_gpg21_format)
{
    rnp_ffi_t ffi = NULL;

    /* GPG21 is the CLI-only keystore format and must be rejected by the library */
    assert_rnp_failure(rnp_ffi_create(&ffi, "GPG21", "GPG21"));
    assert_null(ffi);
    assert_rnp_failure(rnp_ffi_create(&ffi, "GPG", "GPG21"));
    assert_null(ffi);

    /* KBX pubring + G10 secret keyring is what GPG21 maps to */
    assert_rnp_success(rnp_ffi_create(&ffi, RNP_KEYSTORE_KBX, RNP_KEYSTORE_G10));
    assert_non_null(ffi);
    rnp_ffi_destroy(ffi);

    /* public formats are still accepted */
    assert_rnp_success(rnp_ffi_create(&ffi, RNP_KEYSTORE_GPG, RNP_KEYSTORE_GPG));
    rnp_ffi_destroy(ffi);
}
