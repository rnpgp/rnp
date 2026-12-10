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

#include "../rnp_tests.h"
#include "../support.h"
#include "librepgp/stream-common.h"
#include "librepgp/stream-armor.h"

static rnp_result_t
failing_write(pgp_dest_t *dst, const void *buf, size_t len)
{
    return RNP_ERROR_WRITE;
}

TEST_F(rnp_tests, issue_1168_armor_flush_error_tracked)
{
    /* message big enough to overflow the output cache and reach the write callback */
    std::vector<uint8_t> msg(60000, 'a');
    pgp_source_t         src = {};
    assert_rnp_success(init_mem_src(&src, msg.data(), msg.size(), false));
    pgp_dest_t writedst = {};
    writedst.write = failing_write;
    /* previously the write error was not tracked and RNP_SUCCESS was returned */
    assert_int_equal(rnp_armor_source(&src, &writedst, PGP_ARMORED_MESSAGE),
                     RNP_ERROR_WRITE);
    assert_int_equal(writedst.werr, RNP_ERROR_WRITE);
    src.close();
}
