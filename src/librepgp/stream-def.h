/*
 * Copyright (c) 2017-2020, [Ribose Inc](https://www.ribose.com).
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

#ifndef STREAM_DEF_H_
#define STREAM_DEF_H_

#define CT_BUF_LEN 4096
#define CH_CR ('\r')
#define CH_LF ('\n')
#define CH_EQ ('=')
#define CH_DASH ('-')
#define CH_SPACE (' ')
#define CH_TAB ('\t')
#define CH_COMMA (',')
#define ST_CR ("\r")
#define ST_LF ("\n")
#define ST_CRLF ("\r\n")
#define ST_CRLFCRLF ("\r\n\r\n")
#define ST_DASHSP ("- ")
#define ST_COMMA (",")

#define ST_DASHES ("-----")
#define ST_ARMOR_BEGIN ("-----BEGIN PGP ")
#define ST_ARMOR_END ("-----END PGP ")
#define ST_CLEAR_BEGIN ("-----BEGIN PGP SIGNED MESSAGE-----")
#define ST_SIG_BEGIN ("\n-----BEGIN PGP SIGNATURE-----")
#define ST_HEADER_VERSION ("Version: ")
#define ST_HEADER_COMMENT ("Comment: ")
#define ST_HEADER_HASH ("Hash: ")
#define ST_HEADER_CHARSET ("Charset: ")
#define ST_FROM ("From")

/* Preallocated cache length for AEAD encryption/decryption */
#define PGP_AEAD_CACHE_LEN (PGP_INPUT_CACHE_SIZE + 2 * PGP_AEAD_MAX_TAG_LEN)

/* Maximum OpenPGP packet nesting level */
#define MAXIMUM_NESTING_LEVEL 32
#define MAXIMUM_STREAM_PKTS 16
#define MAXIMUM_ERROR_PKTS 64

/* Limits for the packet dump, making nested decompression bombs and packet
 * floods non-lethal for memory/time (both text and JSON dump paths) */
#define MAXIMUM_DUMP_PKTS 32768
#define MAXIMUM_DUMP_DECOMPRESSED_SIZE (256 * 1024 * 1024)
/* Maximum amount of the collected PKESK/SKESK packet data used to decrypt the
 * encrypted packet during the dump */
#define MAXIMUM_DUMP_SKEY_DATA (1024 * 1024)

/* Maximum decompressed data per message, summed across all compression layers.
 * Protects the message processing path from decompression bombs; 0 disables the limit. */
#define MAXIMUM_DECOMPRESSED_SIZE (16ULL * 1024 * 1024 * 1024)

/* Maximum decrypted plaintext held in memory by the authenticated-output mode while
 * the authentication of the encryption layer is pending; 0 disables the limit. */
#define MAXIMUM_AUTHENTICATED_OUTPUT_SIZE (4ULL * 1024 * 1024)
/* Default resource limits for verification and decryption (see rnp_resource_profile_t
 * in rnp.h). 0 disables a limit. */
#define MAXIMUM_INPUT_SIZE (1ULL * 1024 * 1024 * 1024)
#define MAXIMUM_PACKET_COUNT 65536
#define MAXIMUM_SIGNATURE_COUNT 16384
#define MAXIMUM_KEY_COUNT 4096

/* Maximum cleartext message size buffered while verifying v6 cleartext
 * signatures (their salt is carried in the signature packet following the
 * text). Larger cleartext messages still verify v4 signatures streamingly,
 * but v6 cleartext signature verification fails with a signature error. */
#define MAXIMUM_CLEARTEXT_BUFFER_SIZE (64 * 1024 * 1024)

/* Maximum text line length supported by GnuPG */
#define MAXIMUM_GNUPG_LINELEN 19995

#endif /* !STREAM_DEF_H_ */
