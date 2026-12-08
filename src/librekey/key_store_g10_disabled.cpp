/*
 * Copyright (c) 2026, [Ribose Inc](https://www.ribose.com).
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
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

/* Stub for the G10 key store, used instead of key_store_g10.cpp by the builds
 * with ENABLE_G10=Off (see issue #2252). Such a build does not need the sexpp
 * library at all, but the symbols are kept in place so that the library ABI
 * stays the same, and every G10 operation reports the missing support instead
 * of failing somewhere deeper in the key store.
 */

#include "key_store_g10.h"

#include "logging.h"

static bool
g10_disabled(const char *operation)
{
    RNP_LOG("G10 key store support is not compiled in (ENABLE_G10=Off): %s", operation);
    return false;
}

bool
rnp_key_store_gnupg_sexp_to_dst(rnp::Key &, pgp_dest_t &)
{
    return g10_disabled("cannot write a key as an s-expression");
}

bool
g10_write_seckey(pgp_dest_t *, pgp_key_pkt_t *, const char *, rnp::SecurityContext &)
{
    return g10_disabled("cannot write a secret key");
}

pgp_key_pkt_t *
g10_decrypt_seckey(const rnp::RawPacket &, const pgp_key_pkt_t &, const char *)
{
    g10_disabled("cannot decrypt a secret key");
    return NULL;
}

namespace rnp {

bool
KeyStore::load_g10(pgp_source_t &, const KeyProvider *)
{
    return g10_disabled("cannot load a key store");
}

} // namespace rnp
