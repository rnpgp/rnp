/*
 * Copyright (c) 2018-2022, [Ribose Inc](https://www.ribose.com).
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

#include "rnp_tests.h"
#include "support.h"
#include "rnp.h"
#include "crypto/hash.hpp"
#include "crypto/hash_crc24.hpp"
#include "crypto/mpi.hpp"
#include "crypto/signatures.h"
#include "key.hpp"
#include <time.h>
#include "rnp.h"
#include <librepgp/stream-ctx.h>
#include <librepgp/stream-packet.h>
#include <librepgp/stream-sig.h>
#include <librepgp/stream-key.h>
#include <librepgp/stream-dump.h>
#include <librepgp/stream-armor.h>
#include <librepgp/stream-write.h>
#include <librepgp/stream-pipeline.h>
#include <algorithm>
#include <stdio.h>
#include "time-utils.h"

static bool
stream_hash_file(rnp::Hash &hash, const char *path)
{
    pgp_source_t src;
    if (init_file_src(&src, path)) {
        return false;
    }

    bool res = false;
    do {
        uint8_t readbuf[1024];
        size_t  read = 0;
        if (!src.read(readbuf, sizeof(readbuf), &read)) {
            goto finish;
        } else if (read == 0) {
            break;
        }
        hash.add(readbuf, read);
    } while (1);

    res = true;
finish:
    src.close();
    return res;
}

TEST_F(rnp_tests, test_stream_memory)
{
    const char *data = "Sample data to test memory streams";
    size_t      datalen;
    pgp_dest_t  memdst;
    void *      mown;
    void *      mcpy;

    datalen = strlen(data) + 1;

    /* populate memory dst and own inner data */
    assert_rnp_success(init_mem_dest(&memdst, NULL, 0));
    assert_rnp_success(memdst.werr);
    dst_write(&memdst, data, datalen);
    assert_rnp_success(memdst.werr);
    assert_int_equal(memdst.writeb, datalen);

    assert_non_null(mcpy = mem_dest_get_memory(&memdst));
    assert_false(memcmp(mcpy, data, datalen));
    assert_non_null(mown = mem_dest_own_memory(&memdst));
    assert_false(memcmp(mown, data, datalen));
    dst_close(&memdst, true);
    /* make sure we own data after close */
    assert_false(memcmp(mown, data, datalen));
    free(mown);
    /* make sure init_mem_src fails with NULL parameter */
    pgp_source_t memsrc;
    assert_rnp_failure(init_mem_src(&memsrc, NULL, 12, false));
    assert_rnp_failure(init_mem_src(&memsrc, NULL, 12, true));
}

TEST_F(rnp_tests, test_stream_memory_discard)
{
    pgp_dest_t   memdst = {};
    char         mem[32];
    const char * hexes = "123456789ABCDEF";
    const size_t hexes_len = 15;

    /* init mem dst and write some data */
    assert_rnp_success(init_mem_dest(&memdst, mem, sizeof(mem)));
    dst_write(&memdst, "Hello", 5);
    assert_int_equal(memdst.writeb, 5);
    dst_write(&memdst, ", ", 2);
    assert_int_equal(memdst.writeb, 7);
    dst_write(&memdst, "world!\n", 7);
    assert_int_equal(memdst.writeb, 14);
    /* Now discard overflowing data and attempt to overflow it */
    mem_dest_discard_overflow(&memdst, true);
    dst_write(&memdst, "Hello, world!\n", 14);
    assert_int_equal(memdst.writeb, 28);
    assert_int_equal(memdst.werr, RNP_SUCCESS);
    dst_write(&memdst, hexes, hexes_len);
    /* While extra data is discarded, writeb is still incremented by hexes_len */
    assert_int_equal(memdst.writeb, 43);
    assert_int_equal(memdst.werr, RNP_SUCCESS);
    assert_int_equal(memcmp(mem, "Hello, world!\nHello, world!\n1234", 32), 0);
    dst_write(&memdst, hexes, hexes_len);
    assert_int_equal(memdst.writeb, 58);
    assert_int_equal(memdst.werr, RNP_SUCCESS);
    assert_int_equal(memcmp(mem, "Hello, world!\nHello, world!\n1234", 32), 0);
    /* Now make sure that error is generated */
    mem_dest_discard_overflow(&memdst, false);
    dst_write(&memdst, hexes, hexes_len);
    assert_int_equal(memdst.writeb, 58);
    assert_int_not_equal(memdst.werr, RNP_SUCCESS);

    dst_close(&memdst, true);
    assert_int_equal(memcmp(mem, "Hello, world!\nHello, world!\n1234", 32), 0);

    /* Now do tests with dynamic memory allocation */
    const size_t bytes = 12345;
    assert_rnp_success(init_mem_dest(&memdst, NULL, bytes));
    for (size_t i = 0; i < bytes / hexes_len; i++) {
        dst_write(&memdst, hexes, hexes_len);
        assert_int_equal(memdst.writeb, (i + 1) * hexes_len);
        assert_int_equal(memdst.werr, RNP_SUCCESS);
    }

    mem_dest_discard_overflow(&memdst, true);
    dst_write(&memdst, hexes, hexes_len);
    assert_int_equal(memdst.writeb, bytes - bytes % hexes_len + hexes_len);
    assert_int_equal(memdst.werr, RNP_SUCCESS);
    mem_dest_discard_overflow(&memdst, false);
    dst_write(&memdst, hexes, hexes_len);
    assert_int_equal(memdst.writeb, bytes - bytes % hexes_len + hexes_len);
    assert_int_not_equal(memdst.werr, RNP_SUCCESS);
    dst_write(&memdst, hexes, hexes_len);
    assert_int_equal(memdst.writeb, bytes - bytes % hexes_len + hexes_len);
    assert_int_not_equal(memdst.werr, RNP_SUCCESS);
    dst_close(&memdst, true);
}

static void
copy_tmp_path(char *buf, size_t buflen, pgp_dest_t *dst)
{
    typedef struct pgp_dest_file_param_t {
        int         fd;
        int         errcode;
        bool        overwrite;
        std::string path;
    } pgp_dest_file_param_t;

    pgp_dest_file_param_t *param = (pgp_dest_file_param_t *) dst->param;
    strncpy(buf, param->path.c_str(), buflen - 1);
}

TEST_F(rnp_tests, test_stream_file)
{
    const char * filename = "dummyfile.dat";
    const char * dirname = "dummydir";
    const char * file2name = "dummydir/dummyfile.dat";
    const char * filedata = "dummy message to be stored in the file";
    const int    iterations = 10000;
    const int    filedatalen = strlen(filedata);
    char         tmpname[128] = {0};
    uint8_t      tmpbuf[1024] = {0};
    pgp_dest_t   dst = {};
    pgp_source_t src = {};

    /* try to read non-existing file */
    assert_rnp_failure(init_file_src(&src, filename));
    assert_rnp_failure(init_file_src(&src, dirname));
    /* create dir */
    assert_int_equal(RNP_MKDIR(dirname, S_IRWXU), 0);
    /* attempt to read or create file in place of directory */
    assert_rnp_failure(init_file_src(&src, dirname));
    assert_rnp_failure(init_file_dest(&dst, dirname, false));
    /* with overwrite flag it must succeed, then delete it */
    assert_rnp_success(init_file_dest(&dst, dirname, true));
    assert_int_equal(file_size(dirname), 0);
    dst_close(&dst, true);
    /* create dir back */
    assert_int_equal(RNP_MKDIR(dirname, S_IRWXU), 0);

    /* write some data to the file and the discard it */
    assert_rnp_success(init_file_dest(&dst, filename, false));
    dst_write(&dst, filedata, filedatalen);
    assert_int_not_equal(file_size(filename), -1);
    dst_close(&dst, true);
    assert_int_equal(file_size(filename), -1);

    /* write some data to the file and make sure it is written */
    assert_rnp_success(init_file_dest(&dst, filename, false));
    dst_write(&dst, filedata, filedatalen);
    assert_int_not_equal(file_size(filename), -1);
    dst_close(&dst, false);
    assert_int_equal(file_size(filename), filedatalen);

    /* attempt to create file over existing without overwrite flag */
    assert_rnp_failure(init_file_dest(&dst, filename, false));
    assert_int_equal(file_size(filename), filedatalen);

    /* overwrite file - it should be truncated, then write bunch of bytes */
    assert_rnp_success(init_file_dest(&dst, filename, true));
    assert_int_equal(file_size(filename), 0);
    for (int i = 0; i < iterations; i++) {
        dst_write(&dst, filedata, filedatalen);
    }
    /* and some smaller writes */
    for (int i = 0; i < 5 * iterations; i++) {
        dst_write(&dst, "zzz", 3);
    }
    dst_close(&dst, false);
    assert_int_equal(file_size(filename), iterations * (filedatalen + 15));

    /* read file back, checking the contents */
    assert_rnp_success(init_file_src(&src, filename));
    for (int i = 0; i < iterations; i++) {
        size_t read = 0;
        assert_true(src.read(tmpbuf, filedatalen, &read));
        assert_int_equal(read, filedatalen);
        assert_int_equal(memcmp(tmpbuf, filedata, filedatalen), 0);
    }
    for (int i = 0; i < 5 * iterations; i++) {
        size_t read = 0;
        assert_true(src.read(tmpbuf, 3, &read));
        assert_int_equal(read, 3);
        assert_int_equal(memcmp(tmpbuf, "zzz", 3), 0);
    }
    src.close();

    /* overwrite and discard - file should be deleted */
    assert_rnp_success(init_file_dest(&dst, filename, true));
    assert_int_equal(file_size(filename), 0);
    for (int i = 0; i < iterations; i++) {
        dst_write(&dst, "hello", 6);
    }
    dst_close(&dst, true);
    assert_int_equal(file_size(filename), -1);

    /* create and populate file in subfolder */
    assert_rnp_success(init_file_dest(&dst, file2name, true));
    assert_int_equal(file_size(file2name), 0);
    for (int i = 0; i < iterations; i++) {
        dst_write(&dst, filedata, filedatalen);
    }
    dst_close(&dst, false);
    assert_int_equal(file_size(file2name), filedatalen * iterations);
    assert_int_equal(rnp_unlink(file2name), 0);

    /* create and populate file stream, using tmp name before closing */
    assert_rnp_success(init_tmpfile_dest(&dst, filename, false));
    copy_tmp_path(tmpname, sizeof(tmpname), &dst);
    assert_int_equal(file_size(tmpname), 0);
    assert_int_equal(file_size(filename), -1);
    for (int i = 0; i < iterations; i++) {
        dst_write(&dst, filedata, filedatalen);
    }
    dst_close(&dst, false);
    assert_int_equal(file_size(tmpname), -1);
    assert_int_equal(file_size(filename), filedatalen * iterations);

    /* create and then discard file stream, using tmp name before closing */
    assert_rnp_success(init_tmpfile_dest(&dst, filename, true));
    copy_tmp_path(tmpname, sizeof(tmpname), &dst);
    assert_int_equal(file_size(tmpname), 0);
    dst_write(&dst, filedata, filedatalen);
    /* make sure file was not overwritten */
    assert_int_equal(file_size(filename), filedatalen * iterations);
    dst_close(&dst, true);
    assert_int_equal(file_size(tmpname), -1);
    assert_int_equal(file_size(filename), filedatalen * iterations);

    /* create and then close file stream, using tmp name before closing. No overwrite. */
    assert_rnp_success(init_tmpfile_dest(&dst, filename, false));
    copy_tmp_path(tmpname, sizeof(tmpname), &dst);
    assert_int_equal(file_size(tmpname), 0);
    dst_write(&dst, filedata, filedatalen);
    /* make sure file was not overwritten */
    assert_int_equal(file_size(filename), filedatalen * iterations);
    assert_rnp_failure(dst_finish(&dst));
    dst_close(&dst, false);
    assert_int_equal(file_size(tmpname), filedatalen);
    assert_int_equal(file_size(filename), filedatalen * iterations);
    assert_int_equal(rnp_unlink(tmpname), 0);

    /* create and then close file stream, using tmp name before closing. Overwrite existing. */
    assert_rnp_success(init_tmpfile_dest(&dst, filename, true));
    copy_tmp_path(tmpname, sizeof(tmpname), &dst);
    assert_int_equal(file_size(tmpname), 0);
    dst_write(&dst, filedata, filedatalen);
    /* make sure file was not overwritten yet */
    assert_int_equal(file_size(filename), filedatalen * iterations);
    assert_rnp_success(dst_finish(&dst));
    dst_close(&dst, false);
    assert_int_equal(file_size(tmpname), -1);
    assert_int_equal(file_size(filename), filedatalen);

    /* make sure we can overwrite directory */
    assert_rnp_success(init_tmpfile_dest(&dst, dirname, true));
    copy_tmp_path(tmpname, sizeof(tmpname), &dst);
    assert_int_equal(file_size(tmpname), 0);
    dst_write(&dst, filedata, filedatalen);
    /* make sure file was not overwritten yet */
    assert_int_equal(file_size(dirname), -1);
    assert_rnp_success(dst_finish(&dst));
    dst_close(&dst, false);
    assert_int_equal(file_size(tmpname), -1);
    assert_int_equal(file_size(dirname), filedatalen);

    /* cleanup */
    assert_int_equal(rnp_unlink(dirname), 0);
}

/* Frame a literal data packet with the given payload, wrapped into an uncompressed
 * compressed packet, so a large message can be built without a compression library. */
static std::vector<uint8_t>
compressed_literal_packet(const std::vector<uint8_t> &payload)
{
    pgp_packet_body_t lit(PGP_PKT_LITDATA);
    lit.add_byte('b');
    lit.add_byte(0);
    lit.add_uint32(0);
    lit.add(payload.data(), payload.size());
    rnp::MemoryDest litdst;
    lit.write(litdst.dst());
    auto litpkt = litdst.to_vector();

    pgp_packet_body_t comp(PGP_PKT_COMPRESSED);
    comp.add_byte(PGP_C_NONE);
    comp.add(litpkt.data(), litpkt.size());

    rnp::MemoryDest dst;
    comp.write(dst.dst());
    return dst.to_vector();
}

TEST_F(rnp_tests, test_stream_decompression_limit)
{
    /* message decompressing to well over the default literal size */
    std::vector<uint8_t> payload(2 * 1024 * 1024, 'x');
    auto                 msg = compressed_literal_packet(payload);

    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(rnp_ffi_set_key_provider(ffi, unused_getkeycb, NULL));
    assert_rnp_success(rnp_ffi_set_pass_provider(ffi, unused_getpasscb, NULL));

    rnp_input_t     input = NULL;
    rnp_output_t    output = NULL;
    rnp_op_verify_t op = NULL;

    /* limit below the message size: processing must fail */
    assert_rnp_success(rnp_input_from_memory(&input, msg.data(), msg.size(), false));
    assert_rnp_success(rnp_output_to_null(&output));
    assert_rnp_success(rnp_op_verify_create(&op, ffi, input, output));
    assert_rnp_success(rnp_op_verify_set_output_limit(op, 1024 * 1024));
    assert_rnp_failure(rnp_op_verify_execute(op));
    rnp_op_verify_destroy(op);
    rnp_input_destroy(input);
    rnp_output_destroy(output);

    /* unlimited: processing succeeds */
    assert_rnp_success(rnp_input_from_memory(&input, msg.data(), msg.size(), false));
    assert_rnp_success(rnp_output_to_null(&output));
    assert_rnp_success(rnp_op_verify_create(&op, ffi, input, output));
    assert_rnp_success(rnp_op_verify_set_output_limit(op, 0));
    assert_rnp_success(rnp_op_verify_execute(op));
    rnp_op_verify_destroy(op);
    rnp_input_destroy(input);
    rnp_output_destroy(output);

    /* default limit does not affect normal-sized messages */
    assert_rnp_success(rnp_input_from_memory(&input, msg.data(), msg.size(), false));
    assert_rnp_success(rnp_output_to_null(&output));
    assert_rnp_success(rnp_op_verify_create(&op, ffi, input, output));
    assert_rnp_success(rnp_op_verify_execute(op));
    rnp_op_verify_destroy(op);
    rnp_input_destroy(input);
    rnp_output_destroy(output);

    rnp_ffi_destroy(ffi);
}

TEST_F(rnp_tests, test_stream_resource_limits)
{
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(rnp_ffi_set_key_provider(ffi, unused_getkeycb, NULL));
    assert_rnp_success(rnp_ffi_set_pass_provider(ffi, unused_getpasscb, NULL));

    /* 2 MiB message in an uncompressed packet inside a compressed packet */
    std::vector<uint8_t> payload(2 * 1024 * 1024, 'x');
    auto                 msg = compressed_literal_packet(payload);

    auto verify_with_profile = [&](const std::vector<uint8_t> &input,
                                   rnp_resource_profile_t *    profile,
                                   rnp_result_t &              res,
                                   size_t &                    outlen) {
        rnp_input_t     in = NULL;
        rnp_output_t    out = NULL;
        rnp_op_verify_t op = NULL;
        assert_rnp_success(rnp_input_from_memory(&in, input.data(), input.size(), false));
        assert_rnp_success(rnp_output_to_memory(&out, 0));
        assert_rnp_success(rnp_op_verify_create(&op, ffi, in, out));
        assert_rnp_success(rnp_op_verify_set_resource_profile(op, profile));
        res = rnp_op_verify_execute(op);
        rnp_op_verify_destroy(op);
        rnp_input_destroy(in);
        uint8_t *buf = NULL;
        outlen = 0;
        assert_rnp_success(rnp_output_memory_get_buf(out, &buf, &outlen, false));
        rnp_output_destroy(out);
    };

    rnp_resource_profile_t profile;
    rnp_resource_profile_init(&profile);
    /* the defaults allow the message */
    size_t       outlen = 0;
    rnp_result_t res = RNP_SUCCESS;
    verify_with_profile(msg, &profile, res, outlen);
    assert_rnp_success(res);
    assert_int_equal(outlen, payload.size());

    /* input size limit; no output is produced */
    rnp_resource_profile_init(&profile);
    profile.max_input_bytes = msg.size() - 1;
    verify_with_profile(msg, &profile, res, outlen);
    assert_int_equal(res, RNP_ERROR_RESOURCE_LIMIT);
    assert_int_equal(outlen, 0);

    /* decompressed data limit (the literal data expands to 2 MiB) */
    rnp_resource_profile_init(&profile);
    profile.max_decompressed_bytes = 1024 * 1024;
    verify_with_profile(msg, &profile, res, outlen);
    assert_int_equal(res, RNP_ERROR_RESOURCE_LIMIT);
    assert_true(outlen < payload.size());

    /* nesting depth limit: compressed packet plus literal data packet */
    rnp_resource_profile_init(&profile);
    profile.max_nesting_depth = 1;
    verify_with_profile(msg, &profile, res, outlen);
    assert_int_equal(res, RNP_ERROR_RESOURCE_LIMIT);
    assert_int_equal(outlen, 0);

    /* packet count limit */
    rnp_resource_profile_init(&profile);
    profile.max_packets = 1;
    verify_with_profile(msg, &profile, res, outlen);
    assert_int_equal(res, RNP_ERROR_RESOURCE_LIMIT);
    assert_int_equal(outlen, 0);

    /* 0 disables the limits */
    rnp_resource_profile_init(&profile);
    profile.max_input_bytes = 0;
    profile.max_decompressed_bytes = 0;
    profile.max_packets = 0;
    profile.max_nesting_depth = 0;
    profile.max_signatures = 0;
    verify_with_profile(msg, &profile, res, outlen);
    assert_rnp_success(res);
    assert_int_equal(outlen, payload.size());

    rnp_ffi_destroy(ffi);
}

TEST_F(rnp_tests, test_stream_signatures)
{
    pgp::pkt::Signature sig;
    pgp_source_t        sigsrc;
    rnp::Key *          key = nullptr;

    /* load keys */
    auto pubring = new rnp::KeyStore("data/test_stream_signatures/pub.asc", global_ctx);
    assert_true(pubring->load());
    /* load signature */
    assert_rnp_success(init_file_src(&sigsrc, "data/test_stream_signatures/source.txt.sig"));
    assert_rnp_success(sig.parse(sigsrc));
    sigsrc.close();
    /* hash signed file */
    pgp_hash_alg_t halg = sig.halg;
    auto           hash_orig = rnp::Hash::create(halg);
    assert_true(stream_hash_file(*hash_orig, "data/test_stream_signatures/source.txt"));
    /* hash forged file */
    auto hash_forged = rnp::Hash::create(halg);
    assert_true(
      stream_hash_file(*hash_forged, "data/test_stream_signatures/source_forged.txt"));
    /* find signing key */
    assert_non_null(key = pubring->get_signer(sig));
    /* validate signature and fields */
    auto hash = hash_orig->clone();
    assert_int_equal(sig.creation(), 1522241943);
    assert_true(signature_validate(sig, *key->material(), *hash, global_ctx).errors().empty());
    /* check forged file */
    hash = hash_forged->clone();
    assert_false(
      signature_validate(sig, *key->material(), *hash, global_ctx).errors().empty());
    /* now let's create signature and sign file */

    /* load secret key */
    auto secring = new rnp::KeyStore("data/test_stream_signatures/sec.asc", global_ctx);
    assert_true(secring->load());
    assert_non_null(key = secring->get_signer(sig));
    assert_true(key->is_secret());
    /* fill signature */
    uint32_t create = time(NULL);
    uint32_t expire = 123456;
    sig = {};
    sig.version = PGP_V4;
    sig.halg = halg;
    sig.palg = key->alg();
    sig.set_type(PGP_SIG_BINARY);
    sig.set_keyfp(key->fp());
    sig.set_keyid(key->keyid());
    sig.set_creation(create);
    sig.set_expiration(expire);
    /* make use of add_notation() to cover it */
    try {
        std::vector<uint8_t> value;
        value.resize(66000);
        sig.add_notation("dummy@example.com", value, false, true);
        assert_true(false);
    } catch (const rnp::rnp_exception &e) {
        assert_int_equal(e.code(), RNP_ERROR_BAD_PARAMETERS);
    }
    sig.add_notation("dummy@example.com", "make codecov happy!", false);
    sig.fill_hashed_data();
    /* try to sign without decrypting of the secret key */
    hash = hash_orig->clone();
    assert_throw(signature_calculate(sig, *key->material(), *hash, global_ctx));
    /* now unlock the key and sign */
    pgp_password_provider_t pswd_prov(rnp_password_provider_string, (void *) "password");
    assert_true(key->unlock(pswd_prov));
    hash = hash_orig->clone();
    signature_calculate(sig, *key->material(), *hash, global_ctx);
    /* now verify signature */
    hash = hash_orig->clone();
    /* validate signature and fields */
    assert_int_equal(sig.creation(), create);
    assert_int_equal(sig.expiration(), expire);
    assert_true(sig.has_subpkt(PGP_SIG_SUBPKT_ISSUER_FPR));
    assert_true(sig.keyfp() == key->fp());
    assert_true(signature_validate(sig, *key->material(), *hash, global_ctx).errors().empty());
    /* cleanup */
    delete pubring;
    delete secring;
}

TEST_F(rnp_tests, test_stream_signature_embedded_depth)
{
    pgp::pkt::Signature inner;
    pgp_source_t        sigsrc = {};
    assert_rnp_success(init_file_src(&sigsrc, "data/test_stream_signatures/source.txt.sig"));
    assert_rnp_success(inner.parse(sigsrc));
    sigsrc.close();

    /* embed the signature into EmbeddedSignature subpackets, one level at a time; each
     * level carries only the newly embedded signature, so the nesting depth grows by one */
    const pgp::pkt::Signature base = inner;
    for (size_t depth = 1; depth <= pgp::pkt::sigsub::MAX_EMBEDDED_SIGNATURE_DEPTH; depth++) {
        pgp::pkt::Signature outer;
        outer.version = base.version;
        outer.palg = base.palg;
        outer.halg = base.halg;
        outer.lbits = base.lbits;
        outer.material_buf = base.material_buf;
        outer.set_type(base.type());
        pgp::pkt::sigsub::EmbeddedSignature emb;
        emb.set_signature(inner);
        emb.write();
        outer.subpkts.items.push_back(emb.clone());
        outer.fill_hashed_data();
        auto                body = outer.write(false);
        pgp_packet_body_t   pkt(body.data(), body.size());
        pgp::pkt::Signature parsed;
        assert_rnp_success(parsed.parse(pkt));
        inner = std::move(parsed);
    }

    /* one level more than allowed is rejected */
    pgp::pkt::Signature outer;
    outer.version = base.version;
    outer.palg = base.palg;
    outer.halg = base.halg;
    outer.lbits = base.lbits;
    outer.material_buf = base.material_buf;
    outer.set_type(base.type());
    pgp::pkt::sigsub::EmbeddedSignature emb;
    emb.set_signature(inner);
    emb.write();
    outer.subpkts.items.push_back(emb.clone());
    outer.fill_hashed_data();
    auto                body = outer.write(false);
    pgp_packet_body_t   pkt(body.data(), body.size());
    pgp::pkt::Signature parsed;
    assert_rnp_failure(parsed.parse(pkt));
}

#if defined(ENABLE_CRYPTO_REFRESH)
TEST_F(rnp_tests, test_stream_signature_v6_subpkt_len_wrap)
{
    /* v6 signature with a 4-octet hashed subpackets length close to 2^32. With a 32-bit
     * size_t the length check used to wrap and pass, and the subpackets were read past the
     * end of the hashed data buffer. */
    for (uint8_t low : {0xFC, 0xFD, 0xFE, 0xFF}) {
        std::vector<uint8_t> body = {0x06, 0x00, 0x1B, 0x08, 0xFF, 0xFF, 0xFF, low, 0, 0, 0};
        pgp_packet_body_t    pkt(body.data(), body.size());
        pgp::pkt::Signature  sig;
        assert_rnp_failure(sig.parse(pkt));
    }
}
#endif

TEST_F(rnp_tests, test_stream_signatures_revoked_key)
{
    pgp::pkt::Signature sig = {};
    pgp_source_t        sigsrc = {0};

    /* load signature */
    assert_rnp_success(
      init_file_src(&sigsrc, "data/test_stream_signatures/revoked-key-sig.gpg"));
    assert_rnp_success(sig.parse(sigsrc));
    sigsrc.close();
    /* check revocation */
    assert_int_equal(sig.revocation_code(), PGP_REVOCATION_RETIRED);
    assert_string_equal(sig.revocation_reason().c_str(), "For testing!");
}

TEST_F(rnp_tests, test_stream_key_load)
{
    pgp_source_t               keysrc = {0};
    pgp_dest_t                 keydst = {};
    pgp_key_sequence_t         keyseq;
    pgp::Fingerprint           keyfp;
    pgp_transferable_key_t *   key = NULL;
    pgp_transferable_subkey_t *skey = NULL;

    /* public keyring, read-save-read-save armored-read */
    assert_rnp_success(init_file_src(&keysrc, "data/keyrings/1/pubring.gpg"));
    assert_rnp_success(process_pgp_keys(keysrc, keyseq, false));
    assert_true(keyseq.keys.size() > 1);
    keysrc.close();

    assert_rnp_success(init_file_dest(&keydst, "keyout.gpg", true));
    assert_true(write_transferable_keys(keyseq, &keydst, false));
    dst_close(&keydst, false);

    assert_rnp_success(init_file_src(&keysrc, "keyout.gpg"));
    assert_rnp_success(process_pgp_keys(keysrc, keyseq, false));
    keysrc.close();

    assert_rnp_success(init_file_dest(&keydst, "keyout.asc", true));
    assert_true(write_transferable_keys(keyseq, &keydst, true));
    dst_close(&keydst, false);

    assert_rnp_success(init_file_src(&keysrc, "keyout.asc"));
    assert_rnp_success(process_pgp_keys(keysrc, keyseq, false));
    keysrc.close();

    /* secret keyring */
    assert_rnp_success(init_file_src(&keysrc, "data/keyrings/1/secring.gpg"));
    assert_rnp_success(process_pgp_keys(keysrc, keyseq, false));
    assert_true(keyseq.keys.size() > 1);
    keysrc.close();

    assert_rnp_success(init_file_dest(&keydst, "keyout-sec.gpg", true));
    assert_true(write_transferable_keys(keyseq, &keydst, false));
    dst_close(&keydst, false);

    assert_rnp_success(init_file_src(&keysrc, "keyout-sec.gpg"));
    assert_rnp_success(process_pgp_keys(keysrc, keyseq, false));
    keysrc.close();

    assert_rnp_success(init_file_dest(&keydst, "keyout-sec.asc", true));
    assert_true(write_transferable_keys(keyseq, &keydst, true));
    dst_close(&keydst, false);

    assert_rnp_success(init_file_src(&keysrc, "keyout-sec.asc"));
    assert_rnp_success(process_pgp_keys(keysrc, keyseq, false));
    keysrc.close();

    /* armored v3 public key */
    assert_rnp_success(init_file_src(&keysrc, "data/keyrings/4/rsav3-p.asc"));
    assert_rnp_success(process_pgp_keys(keysrc, keyseq, false));
    assert_int_equal(keyseq.keys.size(), 1);
    assert_non_null(key = &keyseq.keys.front());
    keyfp = pgp::Fingerprint(key->key);
    assert_true(cmp_keyid(keyfp.keyid(), "7D0BC10E933404C9"));
    assert_false(cmp_keyid(keyfp.keyid(), "1D0BC10E933404C9"));
    keysrc.close();

    /* armored v3 secret key */
    assert_rnp_success(init_file_src(&keysrc, "data/keyrings/4/rsav3-s.asc"));
    assert_rnp_success(process_pgp_keys(keysrc, keyseq, false));
    assert_int_equal(keyseq.keys.size(), 1);
    assert_non_null(key = &keyseq.keys.front());
    keyfp = pgp::Fingerprint(key->key);
    assert_true(cmp_keyid(keyfp.keyid(), "7D0BC10E933404C9"));
    keysrc.close();

    /* rsa/rsa public key */
    assert_rnp_success(init_file_src(&keysrc, "data/test_stream_key_load/rsa-rsa-pub.asc"));
    assert_rnp_success(process_pgp_keys(keysrc, keyseq, false));
    assert_int_equal(keyseq.keys.size(), 1);
    assert_non_null(key = &keyseq.keys.front());
    keyfp = pgp::Fingerprint(key->key);
    assert_true(cmp_keyfp(keyfp, "6BC04A5A3DDB35766B9A40D82FB9179118898E8B"));
    assert_true(cmp_keyid(keyfp.keyid(), "2FB9179118898E8B"));
    assert_int_equal(key->subkeys.size(), 1);
    assert_false(key->subkeys[0].subkey.pub_data.empty());
    keysrc.close();

    /* rsa/rsa secret key */
    assert_rnp_success(init_file_src(&keysrc, "data/test_stream_key_load/rsa-rsa-sec.asc"));
    assert_rnp_success(process_pgp_keys(keysrc, keyseq, false));
    assert_int_equal(keyseq.keys.size(), 1);
    assert_non_null(key = &keyseq.keys.front());
    keyfp = pgp::Fingerprint(key->key);
    assert_true(cmp_keyfp(keyfp, "6BC04A5A3DDB35766B9A40D82FB9179118898E8B"));
    assert_true(cmp_keyid(keyfp.keyid(), "2FB9179118898E8B"));
    assert_int_equal(key->subkeys.size(), 1);
    assert_false(key->subkeys[0].subkey.pub_data.empty());
    keysrc.close();

    /* dsa/el-gamal public key */
    assert_rnp_success(init_file_src(&keysrc, "data/test_stream_key_load/dsa-eg-pub.asc"));
    assert_rnp_success(process_pgp_keys(keysrc, keyseq, false));
    assert_int_equal(keyseq.keys.size(), 1);
    assert_non_null(key = &keyseq.keys.front());
    keyfp = pgp::Fingerprint(key->key);
    assert_true(cmp_keyfp(keyfp, "091C44CE9CFBC3FF7EC7A64DC8A10A7D78273E10"));
    assert_int_equal(key->subkeys.size(), 1);
    assert_non_null(skey = &key->subkeys.front());
    keyfp = pgp::Fingerprint(skey->subkey);
    assert_true(cmp_keyid(keyfp.keyid(), "02A5715C3537717E"));
    keysrc.close();

    /* dsa/el-gamal secret key */
    assert_rnp_success(init_file_src(&keysrc, "data/test_stream_key_load/dsa-eg-sec.asc"));
    assert_rnp_success(process_pgp_keys(keysrc, keyseq, false));
    assert_int_equal(keyseq.keys.size(), 1);
    assert_non_null(key = &keyseq.keys.front());
    assert_int_equal(key->subkeys.size(), 1);
    assert_false(key->subkeys[0].subkey.pub_data.empty());
    keysrc.close();

    /* curve 25519 ecc public key */
    assert_rnp_success(init_file_src(&keysrc, "data/test_stream_key_load/ecc-25519-pub.asc"));
    assert_rnp_success(process_pgp_keys(keysrc, keyseq, false));
    assert_int_equal(keyseq.keys.size(), 1);
    assert_non_null(key = &keyseq.keys.front());
    keyfp = pgp::Fingerprint(key->key);
    assert_true(cmp_keyfp(keyfp, "21FC68274AAE3B5DE39A4277CC786278981B0728"));
    keysrc.close();

    /* curve 25519 ecc secret key */
    assert_rnp_success(init_file_src(&keysrc, "data/test_stream_key_load/ecc-25519-sec.asc"));
    assert_rnp_success(process_pgp_keys(keysrc, keyseq, false));
    assert_int_equal(keyseq.keys.size(), 1);
    assert_non_null(key = &keyseq.keys.front());
    assert_true(key->subkeys.empty());
    keysrc.close();

    /* eddsa/x25519 ecc public key */
    assert_rnp_success(init_file_src(&keysrc, "data/test_stream_key_load/ecc-x25519-pub.asc"));
    assert_rnp_success(process_pgp_keys(keysrc, keyseq, false));
    assert_int_equal(keyseq.keys.size(), 1);
    assert_non_null(key = &keyseq.keys.front());
    keyfp = pgp::Fingerprint(key->key);
    assert_true(cmp_keyfp(keyfp, "4C9738A6F2BE4E1A796C9B7B941822A0FC1B30A5"));
    assert_int_equal(key->subkeys.size(), 1);
    assert_non_null(skey = &key->subkeys.front());
    keyfp = pgp::Fingerprint(skey->subkey);
    assert_true(cmp_keyid(keyfp.keyid(), "C711187E594376AF"));
    keysrc.close();

    /* eddsa/x25519 ecc secret key */
    assert_rnp_success(init_file_src(&keysrc, "data/test_stream_key_load/ecc-x25519-sec.asc"));
    assert_rnp_success(process_pgp_keys(keysrc, keyseq, false));
    assert_int_equal(keyseq.keys.size(), 1);
    assert_non_null(key = &keyseq.keys.front());
    assert_int_equal(key->subkeys.size(), 1);
    assert_false(key->subkeys[0].subkey.pub_data.empty());
    keysrc.close();

    /* p-256 ecc public key */
    assert_rnp_success(init_file_src(&keysrc, "data/test_stream_key_load/ecc-p256-pub.asc"));
    assert_rnp_success(process_pgp_keys(keysrc, keyseq, false));
    assert_int_equal(keyseq.keys.size(), 1);
    assert_non_null(key = &keyseq.keys.front());
    keyfp = pgp::Fingerprint(key->key);
    assert_true(cmp_keyfp(keyfp, "B54FDEBBB673423A5D0AA54423674F21B2441527"));
    assert_non_null(skey = &key->subkeys.front());
    keyfp = pgp::Fingerprint(skey->subkey);
    assert_true(cmp_keyid(keyfp.keyid(), "37E285E9E9851491"));
    keysrc.close();

    /* p-256 ecc secret key */
    assert_rnp_success(init_file_src(&keysrc, "data/test_stream_key_load/ecc-p256-sec.asc"));
    assert_rnp_success(process_pgp_keys(keysrc, keyseq, false));
    assert_int_equal(keyseq.keys.size(), 1);
    assert_non_null(key = &keyseq.keys.front());
    assert_int_equal(key->subkeys.size(), 1);
    assert_false(key->subkeys[0].subkey.pub_data.empty());
    keysrc.close();

    /* p-384 ecc public key */
    assert_rnp_success(init_file_src(&keysrc, "data/test_stream_key_load/ecc-p384-pub.asc"));
    assert_rnp_success(process_pgp_keys(keysrc, keyseq, false));
    assert_int_equal(keyseq.keys.size(), 1);
    assert_non_null(key = &keyseq.keys.front());
    keyfp = pgp::Fingerprint(key->key);
    assert_true(cmp_keyfp(keyfp, "AB25CBA042DD924C3ACC3ED3242A3AA5EA85F44A"));
    assert_non_null(skey = &key->subkeys.front());
    keyfp = pgp::Fingerprint(skey->subkey);
    assert_true(cmp_keyid(keyfp.keyid(), "E210E3D554A4FAD9"));
    keysrc.close();

    /* p-384 ecc secret key */
    assert_rnp_success(init_file_src(&keysrc, "data/test_stream_key_load/ecc-p384-sec.asc"));
    assert_rnp_success(process_pgp_keys(keysrc, keyseq, false));
    assert_int_equal(keyseq.keys.size(), 1);
    assert_non_null(key = &keyseq.keys.front());
    assert_int_equal(key->subkeys.size(), 1);
    assert_false(key->subkeys[0].subkey.pub_data.empty());
    keysrc.close();

    /* p-521 ecc public key */
    assert_rnp_success(init_file_src(&keysrc, "data/test_stream_key_load/ecc-p521-pub.asc"));
    assert_rnp_success(process_pgp_keys(keysrc, keyseq, false));
    assert_int_equal(keyseq.keys.size(), 1);
    assert_non_null(key = &keyseq.keys.front());
    keyfp = pgp::Fingerprint(key->key);
    assert_true(cmp_keyfp(keyfp, "4FB39FF6FA4857A4BD7EF5B42092CA8324263B6A"));
    assert_non_null(skey = &key->subkeys.front());
    keyfp = pgp::Fingerprint(skey->subkey);
    assert_true(cmp_keyid(keyfp.keyid(), "9853DF2F6D297442"));
    keysrc.close();

    /* p-521 ecc secret key */
    assert_rnp_success(init_file_src(&keysrc, "data/test_stream_key_load/ecc-p521-sec.asc"));
    assert_rnp_success(process_pgp_keys(keysrc, keyseq, false));
    assert_int_equal(keyseq.keys.size(), 1);
    assert_non_null(key = &keyseq.keys.front());
    assert_int_equal(key->subkeys.size(), 1);
    assert_false(key->subkeys[0].subkey.pub_data.empty());
    keysrc.close();

    /* Brainpool P256 ecc public key */
    assert_rnp_success(init_file_src(&keysrc, "data/test_stream_key_load/ecc-bp256-pub.asc"));
    assert_rnp_success(process_pgp_keys(keysrc, keyseq, false));
    assert_int_equal(keyseq.keys.size(), 1);
    assert_non_null(key = &keyseq.keys.front());
    keyfp = pgp::Fingerprint(key->key);
    assert_true(cmp_keyfp(keyfp, "0633C5F72A198F51E650E4ABD0C8A3DAF9E0634A"));
    assert_non_null(skey = &key->subkeys.front());
    keyfp = pgp::Fingerprint(skey->subkey);
    assert_true(cmp_keyid(keyfp.keyid(), "2EDABB94D3055F76"));
    keysrc.close();

    /* Brainpool P256 ecc secret key */
    assert_rnp_success(init_file_src(&keysrc, "data/test_stream_key_load/ecc-bp256-sec.asc"));
    assert_rnp_success(process_pgp_keys(keysrc, keyseq, false));
    assert_int_equal(keyseq.keys.size(), 1);
    assert_non_null(key = &keyseq.keys.front());
    assert_int_equal(key->subkeys.size(), 1);
    assert_false(key->subkeys[0].subkey.pub_data.empty());
    keysrc.close();

    /* Brainpool P384 ecc public key */
    assert_rnp_success(init_file_src(&keysrc, "data/test_stream_key_load/ecc-bp384-pub.asc"));
    assert_rnp_success(process_pgp_keys(keysrc, keyseq, false));
    assert_int_equal(keyseq.keys.size(), 1);
    assert_non_null(key = &keyseq.keys.front());
    keyfp = pgp::Fingerprint(key->key);
    assert_true(cmp_keyfp(keyfp, "5B8A254C823CED98DECD10ED6CF2DCE85599ADA2"));
    assert_non_null(skey = &key->subkeys.front());
    keyfp = pgp::Fingerprint(skey->subkey);
    assert_true(cmp_keyid(keyfp.keyid(), "CFF1BB6F16D28191"));
    keysrc.close();

    /* Brainpool P384 ecc secret key */
    assert_rnp_success(init_file_src(&keysrc, "data/test_stream_key_load/ecc-bp384-sec.asc"));
    assert_rnp_success(process_pgp_keys(keysrc, keyseq, false));
    assert_int_equal(keyseq.keys.size(), 1);
    assert_non_null(key = &keyseq.keys.front());
    assert_int_equal(key->subkeys.size(), 1);
    assert_false(key->subkeys[0].subkey.pub_data.empty());
    keysrc.close();

    /* Brainpool P512 ecc public key */
    assert_rnp_success(init_file_src(&keysrc, "data/test_stream_key_load/ecc-bp512-pub.asc"));
    assert_rnp_success(process_pgp_keys(keysrc, keyseq, false));
    assert_int_equal(keyseq.keys.size(), 1);
    assert_non_null(key = &keyseq.keys.front());
    keyfp = pgp::Fingerprint(key->key);
    assert_true(cmp_keyfp(keyfp, "4C59AB9272AA6A1F60B85BD0AA5C58D14F7B8F48"));
    assert_non_null(skey = &key->subkeys.front());
    keyfp = pgp::Fingerprint(skey->subkey);
    assert_true(cmp_keyid(keyfp.keyid(), "20CDAA1482BA79CE"));
    keysrc.close();

    /* Brainpool P512 ecc secret key */
    assert_rnp_success(init_file_src(&keysrc, "data/test_stream_key_load/ecc-bp512-sec.asc"));
    assert_rnp_success(process_pgp_keys(keysrc, keyseq, false));
    assert_int_equal(keyseq.keys.size(), 1);
    assert_non_null(key = &keyseq.keys.front());
    assert_int_equal(key->subkeys.size(), 1);
    assert_false(key->subkeys[0].subkey.pub_data.empty());
    keysrc.close();

    /* secp256k1 ecc public key, not supported now */
    assert_rnp_success(init_file_src(&keysrc, "data/test_stream_key_load/ecc-p256k1-pub.asc"));
    assert_rnp_success(process_pgp_keys(keysrc, keyseq, false));
    assert_int_equal(keyseq.keys.size(), 1);
    assert_non_null(key = &keyseq.keys.front());
    keyfp = pgp::Fingerprint(key->key);
    assert_true(cmp_keyfp(keyfp, "81F772B57D4EBFE7000A66233EA5BB6F9692C1A0"));
    assert_non_null(skey = &key->subkeys.front());
    keyfp = pgp::Fingerprint(skey->subkey);
    assert_true(cmp_keyid(keyfp.keyid(), "7635401F90D3E533"));
    keysrc.close();

    /* secp256k1 ecc secret key */
    assert_rnp_success(init_file_src(&keysrc, "data/test_stream_key_load/ecc-p256k1-sec.asc"));
    assert_rnp_success(process_pgp_keys(keysrc, keyseq, false));
    assert_int_equal(keyseq.keys.size(), 1);
    assert_non_null(key = &keyseq.keys.front());
    assert_int_equal(key->subkeys.size(), 1);
    assert_false(key->subkeys[0].subkey.pub_data.empty());
    keysrc.close();
}

static void
buggy_key_load_single(const void *keydata, size_t keylen)
{
    pgp_source_t       memsrc = {0};
    pgp_key_sequence_t keyseq;
    size_t             partlen;
    uint8_t *          dataptr;

    /* try truncated load */
    for (partlen = 1; partlen < keylen; partlen += 15) {
        assert_rnp_success(init_mem_src(&memsrc, keydata, partlen, false));
        if (!process_pgp_keys(memsrc, keyseq, false)) {
            /* it may succeed if we accidentally hit some packet boundary */
            assert_false(keyseq.keys.empty());
        } else {
            assert_true(keyseq.keys.empty());
        }
        memsrc.close();
    }

    /* try modified load */
    dataptr = (uint8_t *) keydata;
    for (partlen = 1; partlen < keylen; partlen++) {
        dataptr[partlen] ^= 0xff;
        assert_rnp_success(init_mem_src(&memsrc, keydata, keylen, false));
        /* It may succeed if we accidentally hit some packet boundary, or if the
         * modified algorithm octet turns the key into an unsupported one: the
         * key is then skipped, so an empty result is fine as well. */
        process_pgp_keys(memsrc, keyseq, false);
        memsrc.close();
        dataptr[partlen] ^= 0xff;
    }
}

/* check for memory leaks during buggy key loads */
TEST_F(rnp_tests, test_stream_key_load_errors)
{
    pgp_source_t fsrc = {0};
    pgp_source_t armorsrc = {0};
    pgp_source_t memsrc = {0};

    const char *key_files[] = {"data/keyrings/4/rsav3-p.asc",
                               "data/keyrings/4/rsav3-s.asc",
                               "data/keyrings/1/pubring.gpg",
                               "data/keyrings/1/secring.gpg",
                               "data/test_stream_key_load/dsa-eg-pub.asc",
                               "data/test_stream_key_load/dsa-eg-sec.asc",
                               "data/test_stream_key_load/ecc-25519-pub.asc",
                               "data/test_stream_key_load/ecc-25519-sec.asc",
                               "data/test_stream_key_load/ecc-x25519-pub.asc",
                               "data/test_stream_key_load/ecc-x25519-sec.asc",
                               "data/test_stream_key_load/ecc-p256-pub.asc",
                               "data/test_stream_key_load/ecc-p256-sec.asc",
                               "data/test_stream_key_load/ecc-p384-pub.asc",
                               "data/test_stream_key_load/ecc-p384-sec.asc",
                               "data/test_stream_key_load/ecc-p521-pub.asc",
                               "data/test_stream_key_load/ecc-p521-sec.asc",
                               "data/test_stream_key_load/ecc-bp256-pub.asc",
                               "data/test_stream_key_load/ecc-bp256-sec.asc",
                               "data/test_stream_key_load/ecc-bp384-pub.asc",
                               "data/test_stream_key_load/ecc-bp384-sec.asc",
                               "data/test_stream_key_load/ecc-bp512-pub.asc",
                               "data/test_stream_key_load/ecc-bp512-sec.asc",
                               "data/test_stream_key_load/ecc-p256k1-pub.asc",
                               "data/test_stream_key_load/ecc-p256k1-sec.asc"};

    for (size_t i = 0; i < sizeof(key_files) / sizeof(char *); i++) {
        assert_rnp_success(init_file_src(&fsrc, key_files[i]));
        if (fsrc.is_armored()) {
            assert_rnp_success(init_armored_src(&armorsrc, &fsrc));
            assert_rnp_success(read_mem_src(&memsrc, &armorsrc));
            armorsrc.close();
        } else {
            assert_rnp_success(read_mem_src(&memsrc, &fsrc));
        }
        fsrc.close();
        buggy_key_load_single(mem_src_get_memory(&memsrc), memsrc.size);
        memsrc.close();
    }
}

TEST_F(rnp_tests, test_stream_key_trailing_bytes)
{
    /* a public key packet with trailing bytes after the algorithm-specific
     * fields must be rejected (RFC 4880, 5.5.2) */
    pgp_source_t       src = {0};
    pgp_key_sequence_t keys;
    assert_rnp_success(
      init_file_src(&src, "data/test_stream_key_load/key-trailing-bytes.pub.pgp"));
    assert_rnp_failure(process_pgp_keys(src, keys, false));
    assert_true(keys.keys.empty());
    src.close();
}

TEST_F(rnp_tests, test_stream_key_decrypt)
{
    pgp_source_t               keysrc = {0};
    pgp_key_sequence_t         keyseq;
    pgp_transferable_key_t *   key = NULL;
    pgp_transferable_subkey_t *subkey = NULL;

    /* load and decrypt secret keyring */
    assert_rnp_success(init_file_src(&keysrc, "data/keyrings/1/secring.gpg"));
    assert_rnp_success(process_pgp_keys(keysrc, keyseq, false));
    for (auto &key : keyseq.keys) {
        assert_rnp_failure(decrypt_secret_key(&key.key, "passw0rd"));
        assert_rnp_success(decrypt_secret_key(&key.key, "password"));

        for (auto &subkey : key.subkeys) {
            assert_rnp_failure(decrypt_secret_key(&subkey.subkey, "passw0rd"));
            assert_rnp_success(decrypt_secret_key(&subkey.subkey, "password"));
        }
    }
    keysrc.close();

    /* armored v3 secret key */
    assert_rnp_success(init_file_src(&keysrc, "data/keyrings/4/rsav3-s.asc"));
    assert_rnp_success(process_pgp_keys(keysrc, keyseq, false));
    assert_non_null(key = &keyseq.keys.front());
    assert_rnp_failure(decrypt_secret_key(&key->key, "passw0rd"));
#if defined(ENABLE_IDEA)
    assert_rnp_success(decrypt_secret_key(&key->key, "password"));
#else
    assert_rnp_failure(decrypt_secret_key(&key->key, "password"));
#endif
    keysrc.close();

    /* rsa/rsa secret key */
    assert_rnp_success(init_file_src(&keysrc, "data/test_stream_key_load/rsa-rsa-sec.asc"));
    assert_rnp_success(process_pgp_keys(keysrc, keyseq, false));
    assert_non_null(key = &keyseq.keys.front());
    assert_rnp_success(decrypt_secret_key(&key->key, "password"));
    assert_non_null(subkey = &key->subkeys.front());
    assert_rnp_success(decrypt_secret_key(&subkey->subkey, "password"));
    keysrc.close();

    /* dsa/el-gamal secret key */
    assert_rnp_success(init_file_src(&keysrc, "data/test_stream_key_load/dsa-eg-sec.asc"));
    assert_rnp_success(process_pgp_keys(keysrc, keyseq, false));
    assert_non_null(key = &keyseq.keys.front());
    assert_rnp_success(decrypt_secret_key(&key->key, "password"));
    assert_non_null(subkey = &key->subkeys.front());
    assert_rnp_success(decrypt_secret_key(&subkey->subkey, "password"));
    keysrc.close();

    /* curve 25519 eddsa ecc secret key */
    assert_rnp_success(init_file_src(&keysrc, "data/test_stream_key_load/ecc-25519-sec.asc"));
    assert_rnp_success(process_pgp_keys(keysrc, keyseq, false));
    assert_non_null(key = &keyseq.keys.front());
    assert_rnp_success(decrypt_secret_key(&key->key, "password"));
    keysrc.close();

    /* x25519 ecc secret key */
    assert_rnp_success(init_file_src(&keysrc, "data/test_stream_key_load/ecc-x25519-sec.asc"));
    assert_rnp_success(process_pgp_keys(keysrc, keyseq, false));
    assert_non_null(key = &keyseq.keys.front());
    assert_rnp_success(decrypt_secret_key(&key->key, "password"));
    assert_non_null(subkey = &key->subkeys.front());
    assert_rnp_success(decrypt_secret_key(&subkey->subkey, "password"));
    keysrc.close();

    /* p-256 ecc secret key */
    assert_rnp_success(init_file_src(&keysrc, "data/test_stream_key_load/ecc-p256-sec.asc"));
    assert_rnp_success(process_pgp_keys(keysrc, keyseq, false));
    assert_non_null(key = &keyseq.keys.front());
    assert_rnp_success(decrypt_secret_key(&key->key, "password"));
    assert_non_null(subkey = &key->subkeys.front());
    assert_rnp_success(decrypt_secret_key(&subkey->subkey, "password"));
    keysrc.close();

    /* p-384 ecc secret key */
    assert_rnp_success(init_file_src(&keysrc, "data/test_stream_key_load/ecc-p384-sec.asc"));
    assert_rnp_success(process_pgp_keys(keysrc, keyseq, false));
    assert_non_null(key = &keyseq.keys.front());
    assert_rnp_success(decrypt_secret_key(&key->key, "password"));
    assert_non_null(subkey = &key->subkeys.front());
    assert_rnp_success(decrypt_secret_key(&subkey->subkey, "password"));
    keysrc.close();

    /* p-521 ecc secret key */
    assert_rnp_success(init_file_src(&keysrc, "data/test_stream_key_load/ecc-p521-sec.asc"));
    assert_rnp_success(process_pgp_keys(keysrc, keyseq, false));
    assert_non_null(key = &keyseq.keys.front());
    assert_rnp_success(decrypt_secret_key(&key->key, "password"));
    assert_non_null(subkey = &key->subkeys.front());
    assert_rnp_success(decrypt_secret_key(&subkey->subkey, "password"));
    keysrc.close();
}

TEST_F(rnp_tests, test_stream_key_encrypt)
{
    pgp_source_t       keysrc = {0};
    pgp_dest_t         keydst = {};
    uint8_t            keybuf[16384];
    size_t             keylen;
    pgp_key_sequence_t keyseq;
    pgp_key_sequence_t keyseq2;

    /* load and decrypt secret keyring, then re-encrypt and reload keys */
    assert_rnp_success(init_file_src(&keysrc, "data/keyrings/1/secring.gpg"));
    assert_rnp_success(process_pgp_keys(keysrc, keyseq, false));
    keysrc.close();
    for (auto &key : keyseq.keys) {
        assert_rnp_success(decrypt_secret_key(&key.key, "password"));

        for (auto &subkey : key.subkeys) {
            assert_rnp_success(decrypt_secret_key(&subkey.subkey, "password"));
        }

        /* change password and encryption algorithm */
        key.key.sec_protection.symm_alg = PGP_SA_CAMELLIA_192;
        assert_rnp_success(encrypt_secret_key(&key.key, "passw0rd", global_ctx.rng));
        for (auto &subkey : key.subkeys) {
            subkey.subkey.sec_protection.symm_alg = PGP_SA_CAMELLIA_256;
            assert_rnp_success(encrypt_secret_key(&subkey.subkey, "passw0rd", global_ctx.rng));
        }
        /* write changed key */
        assert_rnp_success(init_mem_dest(&keydst, keybuf, sizeof(keybuf)));
        assert_true(write_transferable_key(key, keydst));
        keylen = keydst.writeb;
        dst_close(&keydst, false);
        /* load and decrypt changed key */
        assert_rnp_success(init_mem_src(&keysrc, keybuf, keylen, false));
        assert_rnp_success(process_pgp_keys(keysrc, keyseq2, false));
        keysrc.close();
        assert_false(keyseq2.keys.empty());
        auto &key2 = keyseq2.keys.front();
        assert_int_equal(key2.key.sec_protection.symm_alg, PGP_SA_CAMELLIA_192);
        assert_rnp_success(decrypt_secret_key(&key2.key, "passw0rd"));

        for (auto &subkey : key2.subkeys) {
            assert_int_equal(subkey.subkey.sec_protection.symm_alg, PGP_SA_CAMELLIA_256);
            assert_rnp_success(decrypt_secret_key(&subkey.subkey, "passw0rd"));
        }
        /* write key without the password */
        key2.key.sec_protection.s2k.usage = PGP_S2KU_NONE;
        assert_rnp_success(encrypt_secret_key(&key2.key, NULL, global_ctx.rng));
        for (auto &subkey : key2.subkeys) {
            subkey.subkey.sec_protection.s2k.usage = PGP_S2KU_NONE;
            assert_rnp_success(encrypt_secret_key(&subkey.subkey, NULL, global_ctx.rng));
        }
        /* write changed key */
        assert_rnp_success(init_mem_dest(&keydst, keybuf, sizeof(keybuf)));
        assert_true(write_transferable_key(key2, keydst));
        keylen = keydst.writeb;
        dst_close(&keydst, false);
        /* load non-encrypted key */
        assert_rnp_success(init_mem_src(&keysrc, keybuf, keylen, false));
        assert_rnp_success(process_pgp_keys(keysrc, keyseq2, false));
        keysrc.close();
        assert_false(keyseq2.keys.empty());
        auto &key3 = keyseq2.keys.front();
        assert_int_equal(key3.key.sec_protection.s2k.usage, PGP_S2KU_NONE);
        assert_rnp_success(decrypt_secret_key(&key3.key, NULL));

        for (auto &subkey : key3.subkeys) {
            assert_int_equal(subkey.subkey.sec_protection.s2k.usage, PGP_S2KU_NONE);
            assert_rnp_success(decrypt_secret_key(&subkey.subkey, NULL));
        }
    }
}

TEST_F(rnp_tests, test_stream_key_signatures)
{
    pgp_source_t       keysrc = {0};
    pgp_key_sequence_t keyseq;
    rnp::Key *         pkey = nullptr;
    rnp::SignatureInfo sinfo;

    /* v3 public key */
    auto pubring = new rnp::KeyStore("data/keyrings/4/rsav3-p.asc", global_ctx);
    assert_true(pubring->load());
    assert_rnp_success(init_file_src(&keysrc, "data/keyrings/4/rsav3-p.asc"));
    assert_rnp_success(process_pgp_keys(keysrc, keyseq, false));
    keysrc.close();
    assert_int_equal(keyseq.keys.size(), 1);
    auto &key = keyseq.keys.front();
    auto &uid = key.userids.front();
    auto &sig = uid.signatures.front();
    assert_non_null(pkey = pubring->get_signer(sig));
    /* check certification signature */
    auto hash = signature_hash_certification(sig, key.key, uid.uid);
    /* this signature uses MD5 hash after the allowed date */
    auto res = signature_validate(sig, *pkey->material(), *hash, global_ctx);
    assert_int_equal(res.errors().size(), 1);
    assert_int_equal(res.errors().at(0), RNP_ERROR_SIG_WEAK_HASH);
    /* add rule which allows MD5 */
    rnp::SecurityRule allow_md5(
      rnp::FeatureType::Hash, PGP_HASH_MD5, rnp::SecurityLevel::Default);
    allow_md5.override = true;
    global_ctx.profile.add_rule(allow_md5);
    hash = signature_hash_certification(sig, key.key, uid.uid);
    assert_true(
      signature_validate(sig, *pkey->material(), *hash, global_ctx).errors().empty());
    /* modify userid and check signature */
    uid.uid.uid[2] = '?';
    hash = signature_hash_certification(sig, key.key, uid.uid);
    assert_false(
      signature_validate(sig, *pkey->material(), *hash, global_ctx).errors().empty());
    /* remove MD5 rule */
    assert_true(global_ctx.profile.del_rule(allow_md5));
    delete pubring;

    /* keyring */
    pubring = new rnp::KeyStore("data/keyrings/1/pubring.gpg", global_ctx);
    assert_true(pubring->load());
    assert_rnp_success(init_file_src(&keysrc, "data/keyrings/1/pubring.gpg"));
    assert_rnp_success(process_pgp_keys(keysrc, keyseq, false));
    keysrc.close();

    /* check key signatures */
    for (auto &keyref : keyseq.keys) {
        for (auto &uid : keyref.userids) {
            /* userid certifications */
            for (auto &sig : uid.signatures) {
                assert_non_null(pkey = pubring->get_signer(sig));
                /* high level interface */
                sinfo.sig = &sig;
                sinfo.validity.reset();
                pkey->validate_cert(sinfo, keyref.key, uid.uid, global_ctx);
                assert_true(sinfo.validity.valid());
                /* low level check */
                auto hash = signature_hash_certification(sig, keyref.key, uid.uid);
                auto res = signature_validate(sig, *pkey->material(), *hash, global_ctx);
                assert_true(res.errors().empty());
                /* modify userid and check signature */
                uid.uid.uid[2] = '?';
                sinfo.validity.reset();
                pkey->validate_cert(sinfo, keyref.key, uid.uid, global_ctx);
                assert_false(sinfo.validity.valid());
                hash = signature_hash_certification(sig, keyref.key, uid.uid);
                res = signature_validate(sig, *pkey->material(), *hash, global_ctx);
                assert_false(res.errors().empty());
            }
        }

        /* subkey binding signatures */
        for (auto &subkey : keyref.subkeys) {
            auto &sig = subkey.signatures.front();
            assert_non_null(pkey = pubring->get_signer(sig));
            /* high level interface */
            sinfo.sig = &sig;
            pgp::KeyID subid = pgp::Fingerprint(subkey.subkey).keyid();
            char       ssubid[PGP_KEY_ID_SIZE * 2 + 1];
            assert_true(rnp::hex_encode(subid.data(), subid.size(), ssubid, sizeof(ssubid)));
            rnp::Key *psub = rnp_tests_get_key_by_id(pubring, ssubid);
            assert_non_null(psub);
            sinfo.validity.reset();
            pkey->validate_binding(sinfo, *psub, global_ctx);
            assert_true(sinfo.validity.valid());
            /* low level check */
            hash = signature_hash_binding(sig, keyref.key, subkey.subkey);
            sinfo.validity.reset();
            pkey->validate_sig(sinfo, *hash, global_ctx);
            assert_true(sinfo.validity.valid());
        }
    }

    delete pubring;
}

static bool
validate_key_sigs(const char *path, rnp::SecurityContext &global_ctx)
{
    auto pubring = new rnp::KeyStore(path, global_ctx);
    bool valid = pubring->load();
    for (auto &key : pubring->keys) {
        key.validate(*pubring);
        valid = valid && key.valid();
    }
    delete pubring;
    return valid;
}

TEST_F(rnp_tests, test_stream_key_signature_validate)
{
    /* v3 public key */
    auto pubring = new rnp::KeyStore("data/keyrings/4/rsav3-p.asc", global_ctx);
    assert_true(pubring->load());
    assert_int_equal(pubring->key_count(), 1);
    rnp::Key &pkey = pubring->keys.front();
    pkey.validate(*pubring);
    /* MD5 signature is marked as invalid by default */
    assert_false(pkey.valid());
    rnp::SecurityRule allow_md5(
      rnp::FeatureType::Hash, PGP_HASH_MD5, rnp::SecurityLevel::Default);
    allow_md5.override = true;
    /* Allow MD5 */
    global_ctx.profile.add_rule(allow_md5);
    /* we need to manually reset signature validity */
    pkey.get_sig(0).validity.reset();
    pkey.revalidate(*pubring);
    assert_true(pkey.valid());
    /* Remove MD5 and revalidate */
    assert_true(global_ctx.profile.del_rule(allow_md5));
    pkey.get_sig(0).validity.reset();
    pkey.revalidate(*pubring);
    assert_false(pkey.valid());
    delete pubring;

    /* keyring */
    pubring = new rnp::KeyStore("data/keyrings/1/pubring.gpg", global_ctx);
    assert_true(pubring->load());
    assert_true(pubring->key_count() > 0);
    int i = 0;
    for (auto &key : pubring->keys) {
        key.validate(*pubring);
        // subkey #2 is expired
        if (i == 2) {
            assert_false(key.valid());
        } else {
            assert_true(key.valid());
        }
        i++;
    }
    delete pubring;

    /* misc key files */
    auto validate = [this](const std::string &file) {
        auto path = "data/test_stream_key_load/" + file;
        return validate_key_sigs(path.c_str(), this->global_ctx);
    };
    assert_true(validate("dsa-eg-pub.asc"));
    assert_true(validate("dsa-eg-sec.asc"));
    assert_true(validate("ecc-25519-pub.asc"));
    assert_true(validate("ecc-25519-sec.asc"));
    assert_true(validate("ecc-x25519-pub.asc"));
    assert_true(validate("ecc-x25519-sec.asc"));
    assert_true(validate("ecc-p256-pub.asc"));
    assert_true(validate("ecc-p256-sec.asc"));
    assert_true(validate("ecc-p384-pub.asc"));
    assert_true(validate("ecc-p384-sec.asc"));
    assert_true(validate("ecc-p521-pub.asc"));
    assert_true(validate("ecc-p521-sec.asc"));
    assert_true(validate("ecc-bp256-pub.asc") == brainpool_enabled());
    assert_true(validate("ecc-bp256-sec.asc") == brainpool_enabled());
    assert_true(validate("ecc-bp384-pub.asc") == brainpool_enabled());
    assert_true(validate("ecc-bp384-sec.asc") == brainpool_enabled());
    assert_true(validate("ecc-bp512-pub.asc") == brainpool_enabled());
    assert_true(validate("ecc-bp512-sec.asc") == brainpool_enabled());
    assert_true(validate("ecc-p256k1-pub.asc"));
    assert_true(validate("ecc-p256k1-sec.asc"));
}

TEST_F(rnp_tests, test_stream_verify_no_key)
{
    cli_rnp_t rnp;
    rnp_cfg   cfg;

    /* setup rnp structure and params */
    cfg.set_str(CFG_KR_PUB_PATH, "");
    cfg.set_str(CFG_KR_SEC_PATH, "");
    cfg.set_str(CFG_KR_PUB_FORMAT, RNP_KEYSTORE_GPG);
    cfg.set_str(CFG_KR_SEC_FORMAT, RNP_KEYSTORE_GPG);
    assert_true(rnp.init(cfg));

    rnp_cfg &rnpcfg = rnp.cfg();
    /* setup cfg for verification */
    rnpcfg.set_str(CFG_INFILE, "data/test_stream_verification/verify_encrypted_no_key.pgp");
    rnpcfg.set_str(CFG_OUTFILE, "output.dat");
    rnpcfg.set_bool(CFG_OVERWRITE, true);
    /* setup operation context */
    assert_rnp_success(
      rnp_ffi_set_pass_provider(rnp.ffi, ffi_string_password_provider, (void *) "pass1"));
    rnpcfg.set_bool(CFG_NO_OUTPUT, false);
    if (sm2_enabled()) {
        /* operation should success if output is not discarded, i.e. operation = decrypt */
        assert_true(cli_rnp_process_file(&rnp));
        assert_int_equal(file_size("output.dat"), 4);
    } else {
        /* operation should fail */
        assert_false(cli_rnp_process_file(&rnp));
        assert_int_equal(file_size("output.dat"), -1);
    }
    /* try second password */
    assert_rnp_success(
      rnp_ffi_set_pass_provider(rnp.ffi, ffi_string_password_provider, (void *) "pass2"));
    assert_true(cli_rnp_process_file(&rnp));
    assert_int_equal(file_size("output.dat"), 4);
    /* decryption/verification fails without password */
    assert_rnp_success(
      rnp_ffi_set_pass_provider(rnp.ffi, ffi_failing_password_provider, NULL));
    assert_false(cli_rnp_process_file(&rnp));
    assert_int_equal(file_size("output.dat"), -1);
    /* decryption/verification fails with wrong password */
    assert_rnp_success(
      rnp_ffi_set_pass_provider(rnp.ffi, ffi_string_password_provider, (void *) "pass_wrong"));
    assert_false(cli_rnp_process_file(&rnp));
    assert_int_equal(file_size("output.dat"), -1);
    /* verification fails if output is discarded, i.e. operation = verify */
    rnpcfg.set_bool(CFG_NO_OUTPUT, true);
    assert_false(cli_rnp_process_file(&rnp));
    assert_int_equal(file_size("output.dat"), -1);

    /* cleanup */
    rnp.end();
}

static bool
check_dump_file_dst(const char *file, bool mpi, bool grip)
{
    rnp::Source src;
    rnp::Dest   dst;

    if (init_file_src(&src.src(), file)) {
        return false;
    }
    if (init_mem_dest(&dst.dst(), NULL, 0)) {
        return false;
    }
    rnp::DumpContextDst ctx(src.src(), dst.dst());
    ctx.set_dump_mpi(mpi);
    ctx.set_dump_grips(grip);

    if (ctx.dump()) {
        return false;
    }
    return true;
}

static bool
check_dump_file_json(const char *file, bool mpi, bool grip)
{
    rnp::Source src;
    if (init_file_src(&src.src(), file)) {
        return false;
    }

    nlohmann::ordered_json jso;
    rnp::DumpContextJson   ctx(src.src(), &jso);
    ctx.set_dump_mpi(mpi);
    ctx.set_dump_grips(grip);

    if (ctx.dump()) {
        return false;
    }
    if (!jso.is_array()) {
        return false;
    }
    /* json_object_put removed: jso */
    return true;
}

static bool
check_dump_file(const char *file, bool mpi, bool grip)
{
    return check_dump_file_dst(file, mpi, grip) && check_dump_file_json(file, mpi, grip);
}

TEST_F(rnp_tests, test_y2k38)
{
    cli_rnp_t rnp;
    rnp_cfg   cfg;

    /* setup rnp structure and params */
    cfg.set_str(CFG_KR_PUB_PATH, "data/keyrings/6");
    cfg.set_str(CFG_KR_SEC_PATH, "data/keyrings/6");
    cfg.set_str(CFG_KR_PUB_FORMAT, RNP_KEYSTORE_GPG);
    cfg.set_str(CFG_KR_SEC_FORMAT, RNP_KEYSTORE_GPG);
    cfg.set_str(CFG_IO_RESS, "stderr.dat");
    assert_true(rnp.init(cfg));

    rnp_cfg &rnpcfg = rnp.cfg();
    /* verify */
    rnpcfg.set_str(CFG_INFILE, "data/test_messages/future.pgp");
    rnpcfg.set_bool(CFG_OVERWRITE, true);
    assert_false(cli_rnp_process_file(&rnp));

    /* clean up and flush the file */
    rnp.end();

    /* check the file for presence of correct dates */
    auto        output = file_to_str("stderr.dat");
    time_t      crtime = 0xC0000000;
    std::string correctMade = "signature made ";
    if (rnp_y2k38_warning(crtime)) {
        correctMade += ">=";
    }
    correctMade += rnp_ctime(crtime);
    assert_true(
      std::search(output.begin(), output.end(), correctMade.begin(), correctMade.end()) !=
      output.end());
    time_t      validtime = rnp_timeadd(crtime, 0xD0000000);
    std::string correctValid = "Valid until ";
    if (rnp_y2k38_warning(validtime)) {
        correctValid += ">=";
    }
    correctValid += rnp_ctime(validtime);
    assert_true(
      std::search(output.begin(), output.end(), correctValid.begin(), correctValid.end()) !=
      output.end());
    unlink("stderr.dat");
}

TEST_F(rnp_tests, test_stream_dumper_y2k38)
{
    rnp::Source src;
    rnp::Dest   dst;
    assert_rnp_success(init_file_src(&src.src(), "data/keyrings/6/pubring.gpg"));
    assert_rnp_success(init_mem_dest(&dst.dst(), NULL, 0));
    rnp::DumpContextDst ctx(src.src(), dst.dst());
    assert_rnp_success(ctx.dump());
    auto   written = (const uint8_t *) mem_dest_get_memory(&dst.dst());
    auto   last = written + dst.writeb();
    time_t timestamp = 2958774690;
    // regenerate time for the current timezone
    std::string correct = "creation time: 2958774690 (";
    if (rnp_y2k38_warning(timestamp)) {
        correct += ">=";
    }
    correct += rnp_ctime(timestamp).substr(0, 24);
    correct += ')';
    assert_true(std::search(written, last, correct.begin(), correct.end()) != last);
}

#if defined(ENABLE_CRYPTO_REFRESH)
static bool
dump_mem_packet(const std::vector<uint8_t> &pkt, std::string &out)
{
    rnp::Source src;
    rnp::Dest   dst;
    if (init_mem_src(&src.src(), pkt.data(), pkt.size(), false) ||
        init_mem_dest(&dst.dst(), NULL, 0)) {
        return false;
    }
    rnp::DumpContextDst ctx(src.src(), dst.dst());
    ctx.set_dump_mpi(true);
    if (ctx.dump()) {
        return false;
    }
    auto written = (const char *) mem_dest_get_memory(&dst.dst());
    out.assign(written, written + dst.writeb());
    return true;
}

TEST_F(rnp_tests, test_stream_dumper_vec)
{
    /* v3 X25519 PKESK: 32-byte ephemeral key, 1-byte encrypted session key */
    std::vector<uint8_t> pkt = {
      0xC1, 0x2D, 0x03, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x19};
    pkt.insert(pkt.end(), 31, 0x11);
    pkt.insert(pkt.end(), {0xEE, 0x02, 0x09, 0xAB});
    std::string dump;
    assert_true(dump_mem_packet(pkt, dump));
    assert_true(dump.find("x25519 ephemeral public key, " + std::string(62, '1') + "ee\n") !=
                std::string::npos);
    assert_true(dump.find("x25519 encrypted session key, ab\n") != std::string::npos);

    /* same, but the encrypted session key is empty */
    pkt = {0xC1, 0x2C, 0x03, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x19};
    pkt.insert(pkt.end(), 32, 0x11);
    pkt.insert(pkt.end(), {0x01, 0x09});
    assert_true(dump_mem_packet(pkt, dump));
    assert_true(dump.find("x25519 encrypted session key, \n") != std::string::npos);
}
#endif

TEST_F(rnp_tests, test_stream_dumper_raw_len)
{
    /* packet length close to 2^32 must not wrap the raw dump length on 32-bit builds */
    const uint8_t pkt[] = {0xC2, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x01, 0x02, 0x03, 0x04};

    rnp::Source src;
    rnp::Dest   dst;
    assert_rnp_success(init_mem_src(&src.src(), pkt, sizeof(pkt), false));
    assert_rnp_success(init_mem_dest(&dst.dst(), NULL, 0));
    rnp::DumpContextDst ctx(src.src(), dst.dst());
    ctx.set_dump_packets(true);
    /* packet body is truncated, so the signature itself fails to parse */
    assert_rnp_failure(ctx.dump());
    auto        written = (const char *) mem_dest_get_memory(&dst.dst());
    std::string dump(written, written + dst.writeb());
    assert_true(dump.find("packet contents (first 4 bytes)") != std::string::npos);
    assert_true(dump.find("00000 | 01 02 03 04 ") != std::string::npos);
}

/* Dump the packets, returning the dump result. The text is filled in even when the dump
 * fails, so the failure reporting can be checked as well. */
static rnp_result_t
dump_mem_pkt(const std::vector<uint8_t> &pkt, std::string &out, bool raw = false)
{
    rnp::Source  src;
    rnp::Dest    dst;
    rnp_result_t res = init_mem_src(&src.src(), pkt.data(), pkt.size(), false);
    if (res) {
        return res;
    }
    if ((res = init_mem_dest(&dst.dst(), NULL, 0))) {
        return res;
    }
    rnp::DumpContextDst ctx(src.src(), dst.dst());
    ctx.set_dump_mpi(true);
    ctx.set_dump_packets(raw);
    res = ctx.dump();
    auto written = (const char *) mem_dest_get_memory(&dst.dst());
    out.assign(written, written + dst.writeb());
    return res;
}

/* Dump the file contents to text */
static bool
dump_file_text(const char *file, std::string &out)
{
    rnp::Source src;
    rnp::Dest   dst;
    if (init_file_src(&src.src(), file) || init_mem_dest(&dst.dst(), NULL, 0)) {
        return false;
    }
    rnp::DumpContextDst ctx(src.src(), dst.dst());
    ctx.set_dump_mpi(true);
    if (ctx.dump()) {
        return false;
    }
    auto written = (const char *) mem_dest_get_memory(&dst.dst());
    out.assign(written, written + dst.writeb());
    return true;
}

#define DUMP_HAS(dump, str) \
    ASSERT_TRUE((dump).find(str) != std::string::npos) << "missing: " << (str) << "\n" << dump

TEST_F(rnp_tests, test_stream_dumper_skipped_packets)
{
    std::string dump;

    /* Marker packet with the correct and with a corrupted body, see RFC 9580, section 5.9 */
    assert_rnp_success(dump_mem_pkt({0xCA, 0x03, 'P', 'G', 'P'}, dump));
    DUMP_HAS(dump, "Marker packet");
    DUMP_HAS(dump, "contents: PGP");
    /* the marker contents are not consumed, so the dump continues past the failure */
    assert_rnp_success(dump_mem_pkt({0xCA, 0x03, 'P', 'G', 'X'}, dump));
    DUMP_HAS(dump, "Marker packet");
    DUMP_HAS(dump, "contents: invalid");

    /* Trust and Modification Detection Code packets have no contents to dump */
    assert_rnp_success(dump_mem_pkt({0xCC, 0x01, 0x00}, dump));
    DUMP_HAS(dump, "packet header 0xcc01 (tag 12, len 1)");
    DUMP_HAS(dump, "Skipping unhandled pkt: 12");

    std::vector<uint8_t> mdc = {0xD3, 0x14};
    mdc.insert(mdc.end(), 20, 0x00);
    assert_rnp_success(dump_mem_pkt(mdc, dump));
    DUMP_HAS(dump, "packet header 0xd314 (tag 19, len 20)");
    DUMP_HAS(dump, "Skipping unhandled pkt: 19");

    /* Padding packet: reported as an unknown one, the contents are skipped */
    assert_rnp_success(dump_mem_pkt({0xD5, 0x04, 0x00, 0x00, 0x00, 0x00}, dump));
    DUMP_HAS(dump, "packet header 0xd504 (tag 21, len 4)");
    DUMP_HAS(dump, "Skipping Unknown pkt: 21");

    /* an unassigned packet tag */
    assert_rnp_success(dump_mem_pkt({0xDE, 0x02, 0x00, 0x00}, dump));
    DUMP_HAS(dump, "packet header 0xde02 (tag 30, len 2)");
    DUMP_HAS(dump, "Skipping Unknown pkt: 30");

    /* raw dump of a packet: the contents are hexdumped on top of the parse attempt */
    assert_rnp_success(dump_mem_pkt({0xCA, 0x03, 'P', 'G', 'P'}, dump, true));
    DUMP_HAS(dump, "packet contents (3 bytes)");
    DUMP_HAS(dump, "50 47 50");
}

#if defined(ENABLE_CRYPTO_REFRESH)
TEST_F(rnp_tests, test_stream_dumper_subpackets)
{
    /* Build a v6 signature carrying the subpackets which the ordinary keys and messages
     * do not have, so the corresponding dump paths are covered. */
    pgp::pkt::Signature sig;
    sig.version = PGP_V6;
    sig.set_type(PGP_SIG_REV_KEY);
    sig.halg = PGP_HASH_SHA256;
    sig.palg = PGP_PKA_ED25519;
    size_t saltlen = 0;
    assert_true(pgp::pkt::Signature::v6_salt_size(sig.halg, &saltlen));
    sig.salt.assign(saltlen, 0x5a);
    sig.set_creation(1600000000);
    const uint8_t    fpbytes[32] = {};
    pgp::Fingerprint fp(fpbytes, sizeof(fpbytes));
    sig.set_keyfp(fp);
    /* the whole set of the key features, including the SEIPD v2 one */
    sig.set_key_features(PGP_KEY_FEATURE_MDC | PGP_KEY_FEATURE_AEAD | PGP_KEY_FEATURE_V5 |
                         PGP_KEY_FEATURE_SEIPDV2);
    sig.set_revocation_reason(PGP_REVOCATION_SUPERSEDED, "replaced by a newer key");
    sig.set_trust(2, 60);
    sig.set_revocable(false);
    sig.set_key_flags(PGP_KF_CERTIFY | PGP_KF_SIGN);
    sig.set_key_expiration(0x100000);
    sig.set_expiration(0x10000);
    sig.set_primary_uid(true);
    sig.set_signer_uid("signer@rnp");
    sig.set_key_server_prefs(0x80);
    sig.set_key_server("ldap://keys.example.com");
    sig.set_preferred_symm_algs({PGP_SA_AES_256, PGP_SA_CAMELLIA_256});
    sig.set_preferred_hash_algs({PGP_HASH_SHA256, PGP_HASH_SHA3_512});
    sig.set_preferred_z_algs({PGP_C_ZIP, PGP_C_ZLIB, PGP_C_BZIP2});
    /* in a v6 signature the AEAD preferences are cipher/mode pairs, so an even count */
    sig.set_preferred_aead_algs({PGP_SA_AES_128, PGP_AEAD_EAX, PGP_SA_AES_256, PGP_AEAD_OCB});
    sig.set_intended_recipient_fp(fp, PGP_V6, false);
    /* both the human-readable and the binary notation */
    sig.add_notation("note@rnp", "value");
    sig.add_notation("raw@rnp", std::vector<uint8_t>({0xde, 0xad, 0xbe, 0xef}), false);
    /* the policy URI has no dedicated setter, so build it from the raw subpacket body */
    const std::string    policy = "https://example.com/policy";
    std::vector<uint8_t> policybody = {uint8_t(PGP_SIG_SUBPKT_POLICY_URI)};
    policybody.insert(policybody.end(), policy.begin(), policy.end());
    auto policysub = pgp::pkt::sigsub::Raw::create(policybody.data(), policybody.size(), true);
    assert_non_null(policysub);
    sig.add_subpkt(std::move(policysub));
    /* the pre-RFC 9580 preferred AEAD algorithms subpacket (type 34), which is still
     * dumped via the algorithm names */
    const uint8_t legacyaead[] = {
      uint8_t(PGP_SIG_SUBPKT_PREFERRED_AEAD), PGP_AEAD_EAX, PGP_AEAD_OCB, PGP_AEAD_GCM};
    auto legacyaeadsub = pgp::pkt::sigsub::Raw::create(legacyaead, sizeof(legacyaead), false);
    assert_non_null(legacyaeadsub);
    sig.add_subpkt(std::move(legacyaeadsub), false);
    /* a subpacket type rnp does not parse, dumped as hex */
    const uint8_t unknown[] = {0x5f, 0x01, 0x02, 0x03};
    auto          unknownsub = pgp::pkt::sigsub::Raw::create(unknown, sizeof(unknown), false);
    assert_non_null(unknownsub);
    sig.add_subpkt(std::move(unknownsub), false);
    /* Ed25519 signature material is 64 octets, no MPI encoding */
    sig.material_buf.assign(64, 0x11);
    sig.fill_hashed_data();
    auto bytes = sig.write();

    std::string dump;
    assert_rnp_success(dump_mem_pkt(bytes, dump));
    DUMP_HAS(dump, "Signature packet");
    DUMP_HAS(dump, "version: 6");
    DUMP_HAS(dump, "type: 32 (Key revocation signature)");
    DUMP_HAS(dump, "public key algorithm: 27 (Ed25519)");
    DUMP_HAS(dump, "hash algorithm: 8 (SHA256)");
    DUMP_HAS(dump, "features: 0x0f ( mdc aead v5 keys SEIPD v2 )");
    DUMP_HAS(dump, "reason for revocation: 1 (Superseded)");
    DUMP_HAS(dump, "message: replaced by a newer key");
    DUMP_HAS(dump, "policy URI: https://example.com/policy");
    DUMP_HAS(dump, "trust signature: amount 60, level 2");
    DUMP_HAS(dump, "revocable: 0");
    DUMP_HAS(dump, "key flags: 0x03 ( certify sign )");
    DUMP_HAS(dump, "key expiration time: 1048576 seconds");
    DUMP_HAS(dump, "signature expiration time: 65536 seconds");
    DUMP_HAS(dump, "primary user ID: 1");
    DUMP_HAS(dump, "signer's user ID: signer@rnp");
    DUMP_HAS(dump, "key server preferences");
    DUMP_HAS(dump, "no-modify: 1");
    DUMP_HAS(dump, "preferred key server: ldap://keys.example.com");
    DUMP_HAS(dump, "preferred symmetric algorithms: AES-256, Camellia-256");
    DUMP_HAS(dump, "preferred hash algorithms: SHA256, SHA3-512");
    DUMP_HAS(dump, "preferred compression algorithms: ZIP, ZLib, BZip2");
    DUMP_HAS(dump, "preferred aead algorithms: EAX, OCB, GCM");
    /* the RFC 9580 AEAD ciphersuite preferences (type 39) have no named dump, so they are
     * dumped as hex */
    DUMP_HAS(dump, ":type 39, len 4");
    DUMP_HAS(dump, "intended recipient fingerprint: ");
    DUMP_HAS(dump, "notation data: note@rnp = value");
    DUMP_HAS(dump, "notation data: raw@rnp = 0xdeadbeef (4 bytes)");
    /* the unparsable subpacket type is dumped as hex */
    DUMP_HAS(dump, "issuer fingerprint: ");
    DUMP_HAS(dump, "ed25519 sig, ");
    /* the signature type specific material */
    DUMP_HAS(dump, "signature material:");
}

TEST_F(rnp_tests, test_stream_dumper_v6_and_aead_v2)
{
    std::string dump;
    /* v6 public key, its direct-key signature and the v6 subkey material */
    assert_true(dump_file_text("data/RFC9580/A.3.transferable-pubkey-v6.asc", dump));
    DUMP_HAS(dump, "version: 6");
    DUMP_HAS(dump, "public key algorithm: 27 (Ed25519)");
    DUMP_HAS(dump, "ed25519, ");
    DUMP_HAS(dump, "type: 31 (Direct-key signature)");
    DUMP_HAS(dump, "features: 0x09 ( mdc SEIPD v2 )");
    /* the RFC 9580 AEAD ciphersuite preferences subpacket has no named dump */
    DUMP_HAS(dump, ":type 39, len 4");
    /* v6 secret key with the AEAD-protected secret material */
    assert_true(dump_file_text("data/RFC9580/A.4.transferable-seckey-v6.asc", dump));
    DUMP_HAS(dump, "Secret key packet");
    DUMP_HAS(dump, "version: 6");
    DUMP_HAS(dump, "secret key material:");
    /* v6 PKESK followed by the v2 SEIPD packet: without a session key the dumper reports
     * the packet and skips its contents */
    assert_true(dump_file_text("data/RFC9580/A.8.5-v6pkesk-v2seipd", dump));
    DUMP_HAS(dump, "packet header 0xc15d (tag 1, len 93)");
    DUMP_HAS(dump, "Public-key encrypted session key packet");
    DUMP_HAS(dump, "version: 6");
    DUMP_HAS(dump, "fingerprint: ");
    DUMP_HAS(dump, "public key algorithm: 25 (X25519)");
    DUMP_HAS(dump, "x25519 ephemeral public key, ");
    DUMP_HAS(dump, "x25519 encrypted session key, ");
    DUMP_HAS(dump, "packet header 0xd269 (tag 18, len 105)");
    DUMP_HAS(dump, "Symmetrically-encrypted integrity protected data packet");
    /* the v6 SKESK */
    assert_true(dump_file_text("data/RFC9580/A.9.5.v6_skesk_eax.asc", dump));
    DUMP_HAS(dump, "packet header 0xc340 (tag 3, len 64)");
    DUMP_HAS(dump, "Symmetric-key encrypted session key packet");
    DUMP_HAS(dump, "version: 6");
    DUMP_HAS(dump, "symmetric algorithm: 7 (AES-128)");
    DUMP_HAS(dump, "s2k hash algorithm: 8 (SHA256)");
    DUMP_HAS(dump, "encrypted key: ");
    /* the pre-RFC 9580 AEAD-encrypted data packet: its header is dumped in full */
    assert_true(dump_file_text("data/test_messages/message.txt.enc-aead-eax", dump));
    /* the v5 SKESK of the same message carries the AEAD algorithm and iv */
    DUMP_HAS(dump, "packet header 0xc34e (tag 3, len 78)");
    DUMP_HAS(dump, "version: 5");
    DUMP_HAS(dump, "aead algorithm: 1 (EAX)");
    DUMP_HAS(dump, "aead iv: 0x162d468e9fafb99afb5fe5e3737ed8be (16 bytes)");
    DUMP_HAS(dump, "packet header 0xd4c033 (tag 20, len 243)");
    DUMP_HAS(dump, "AEAD-encrypted data packet");
    DUMP_HAS(dump, "version: 1");
    DUMP_HAS(dump, "symmetric algorithm: 9 (AES-256)");
    DUMP_HAS(dump, "aead algorithm: 1 (EAX)");
    DUMP_HAS(dump, "chunk size: 0");
    DUMP_HAS(dump, "initialization vector: 0x3410043fdcc0b4b6c27dffb2e0f2d558 (16 bytes)");
    /* the padding packet at the end of a v6 key, see RFC 9580, section 5.10 */
    assert_true(dump_file_text("data/test_stream_key_load/key-v6-trailing-padding.asc", dump));
    DUMP_HAS(dump, "Skipping Unknown pkt: 21");
}
#endif

TEST_F(rnp_tests, test_stream_dumper)
{
    assert_true(check_dump_file("data/keyrings/1/pubring.gpg", false, false));
    assert_true(check_dump_file("data/keyrings/1/secring.gpg", false, false));
    assert_true(check_dump_file("data/keyrings/4/rsav3-p.asc", false, false));
    assert_true(check_dump_file("data/keyrings/4/rsav3-p.asc", true, true));
    assert_true(check_dump_file("data/keyrings/4/rsav3-s.asc", true, false));
    assert_true(check_dump_file("data/test_repgp/encrypted_text.gpg", true, false));
    assert_true(check_dump_file("data/test_repgp/signed.gpg", true, false));
    assert_true(check_dump_file("data/test_repgp/encrypted_key.gpg", true, false));
    assert_true(check_dump_file("data/test_stream_key_load/dsa-eg-pub.asc", true, true));
    assert_true(check_dump_file("data/test_stream_key_load/dsa-eg-sec.asc", true, true));
    assert_true(check_dump_file("data/test_stream_key_load/ecc-25519-pub.asc", true, true));
    assert_true(check_dump_file("data/test_stream_key_load/ecc-25519-sec.asc", true, true));
    assert_true(check_dump_file("data/test_stream_key_load/ecc-x25519-pub.asc", true, true));
    assert_true(check_dump_file("data/test_stream_key_load/ecc-x25519-sec.asc", true, true));
    assert_true(check_dump_file("data/test_stream_key_load/ecc-p256-pub.asc", true, true));
    assert_true(check_dump_file("data/test_stream_key_load/ecc-p256-sec.asc", true, true));
    assert_true(check_dump_file("data/test_stream_key_load/ecc-p384-pub.asc", true, true));
    assert_true(check_dump_file("data/test_stream_key_load/ecc-p384-sec.asc", true, true));
    assert_true(check_dump_file("data/test_stream_key_load/ecc-p521-pub.asc", true, true));
    assert_true(check_dump_file("data/test_stream_key_load/ecc-p521-sec.asc", true, true));
    assert_true(check_dump_file("data/test_stream_key_load/ecc-bp256-pub.asc", true, true));
    assert_true(check_dump_file("data/test_stream_key_load/ecc-bp256-sec.asc", true, true));
    assert_true(check_dump_file("data/test_stream_key_load/ecc-bp384-pub.asc", true, true));
    assert_true(check_dump_file("data/test_stream_key_load/ecc-bp384-sec.asc", true, true));
    assert_true(check_dump_file("data/test_stream_key_load/ecc-bp512-pub.asc", true, true));
    assert_true(check_dump_file("data/test_stream_key_load/ecc-bp512-sec.asc", true, true));
    assert_true(check_dump_file("data/test_stream_key_load/ecc-p256k1-pub.asc", true, true));
    assert_true(check_dump_file("data/test_stream_key_load/ecc-p256k1-sec.asc", true, true));
    assert_true(check_dump_file("data/test_stream_signatures/source.txt.asc", true, true));
    assert_true(check_dump_file("data/test_stream_signatures/source.txt.asc.asc", true, true));
    assert_true(check_dump_file(
      "data/test_stream_verification/verify_encrypted_no_key.pgp", true, true));

    pgp_source_t src;
    pgp_dest_t   dst;
    assert_rnp_success(init_file_src(&src, "data/test_stream_signatures/source.txt"));
    assert_rnp_success(init_mem_dest(&dst, NULL, 0));
    rnp::DumpContextDst ctx(src, dst);
    assert_rnp_failure(ctx.dump());
    src.close();
    dst_close(&dst, false);

    assert_rnp_success(init_file_src(&src, "data/test_messages/message.txt.enc-no-mdc"));
    assert_rnp_success(init_mem_dest(&dst, NULL, 0));
    rnp::DumpContextDst ctx2(src, dst);
    assert_rnp_success(ctx2.dump());
    src.close();
    dst_close(&dst, false);

    assert_rnp_success(init_file_src(&src, "data/test_messages/message.txt.enc-mdc"));
    assert_rnp_success(init_mem_dest(&dst, NULL, 0));
    rnp::DumpContextDst ctx3(src, dst);
    assert_rnp_success(ctx3.dump());
    src.close();
    dst_close(&dst, false);

    assert_rnp_success(init_file_src(&src, "data/test_messages/message-32k-crlf.txt.gpg"));
    assert_rnp_success(init_mem_dest(&dst, NULL, 0));
    rnp::DumpContextDst ctx4(src, dst);
    assert_rnp_success(ctx4.dump());
    src.close();
    dst_close(&dst, false);
}

TEST_F(rnp_tests, test_stream_z)
{
    pgp_source_t src;
    pgp_dest_t   dst;

    /* packet dumper will decompress source stream, making less code lines here */
    if (bzip2_enabled()) {
        assert_rnp_success(init_file_src(&src, "data/test_stream_z/4gb.bzip2"));
        assert_rnp_success(init_null_dest(&dst));
        rnp::DumpContextDst ctx(src, dst);
        ctx.set_dump_mpi(true);
        ctx.set_dump_packets(true);
        assert_rnp_success(ctx.dump());
        src.close();
        dst_close(&dst, true);

        assert_rnp_success(init_file_src(&src, "data/test_stream_z/4gb.bzip2.cut"));
        assert_rnp_success(init_null_dest(&dst));
        rnp::DumpContextDst ctx2(src, dst);
        ctx2.set_dump_mpi(true);
        ctx2.set_dump_packets(true);
        assert_rnp_success(ctx2.dump());
        src.close();
        dst_close(&dst, true);
    }

    assert_rnp_success(init_file_src(&src, "data/test_stream_z/128mb.zlib"));
    assert_rnp_success(init_null_dest(&dst));
    rnp::DumpContextDst ctx3(src, dst);
    ctx3.set_dump_mpi(true);
    ctx3.set_dump_packets(true);
    assert_rnp_success(ctx3.dump());
    src.close();
    dst_close(&dst, true);

    assert_rnp_success(init_file_src(&src, "data/test_stream_z/128mb.zlib.cut"));
    assert_rnp_success(init_null_dest(&dst));
    rnp::DumpContextDst ctx4(src, dst);
    ctx4.set_dump_mpi(true);
    ctx4.set_dump_packets(true);
    assert_rnp_success(ctx4.dump());
    src.close();
    dst_close(&dst, true);

    assert_rnp_success(init_file_src(&src, "data/test_stream_z/128mb.zip"));
    assert_rnp_success(init_null_dest(&dst));
    rnp::DumpContextDst ctx5(src, dst);
    ctx5.set_dump_mpi(true);
    ctx5.set_dump_packets(true);
    assert_rnp_success(ctx5.dump());
    src.close();
    dst_close(&dst, true);

    assert_rnp_success(init_file_src(&src, "data/test_stream_z/128mb.zip.cut"));
    assert_rnp_success(init_null_dest(&dst));
    rnp::DumpContextDst ctx6(src, dst);
    ctx6.set_dump_mpi(true);
    ctx6.set_dump_packets(true);
    assert_rnp_success(ctx6.dump());
    src.close();
    dst_close(&dst, true);
}

/* This test checks for GitHub issue #814.
 */
TEST_F(rnp_tests, test_stream_814_dearmor_double_free)
{
    pgp_source_t src;
    pgp_dest_t   dst;
    const char * buf = "-----BEGIN PGP BAD HEADER-----";

    assert_rnp_success(init_mem_src(&src, buf, strlen(buf), false));
    assert_rnp_success(init_null_dest(&dst));
    assert_rnp_failure(rnp_dearmor_source(&src, &dst));
    src.close();
    dst_close(&dst, true);
}

TEST_F(rnp_tests, test_stream_825_dearmor_blank_line)
{
    pgp_source_t src = {};

    auto keystore = new rnp::KeyStore("", global_ctx);
    assert_rnp_success(
      init_file_src(&src, "data/test_stream_armor/extra_line_before_trailer.asc"));
    assert_true(keystore->load(src));
    assert_int_equal(keystore->key_count(), 2);
    src.close();
    delete keystore;
}

static bool
try_dearmor(const char *str, int len)
{
    pgp_source_t src = {};
    pgp_dest_t   dst = {};
    bool         res = false;

    if (len < 0) {
        return false;
    }
    if (init_mem_src(&src, str, len, false) != RNP_SUCCESS) {
        goto done;
    }
    if (init_null_dest(&dst) != RNP_SUCCESS) {
        goto done;
    }
    res = rnp_dearmor_source(&src, &dst) == RNP_SUCCESS;
done:
    src.close();
    dst_close(&dst, true);
    return res;
}

TEST_F(rnp_tests, test_stream_dearmor_edge_cases)
{
    const char *HDR = "-----BEGIN PGP PUBLIC KEY BLOCK-----";
    const char *B1 = "mDMEWsN6MBYJKwYBBAHaRw8BAQdAAS+nkv9BdVi0JX7g6d+O201bdKhdowbielOo";
    const char *B2 = "ugCpCfi0CWVjYy0yNTUxOYiUBBMWCAA8AhsDBQsJCAcCAyICAQYVCgkICwIEFgID";
    const char *B3 = "AQIeAwIXgBYhBCH8aCdKrjtd45pCd8x4YniYGwcoBQJcVa/NAAoJEMx4YniYGwco";
    const char *B4 = "lFAA/jMt3RUUb5xt63JW6HFcrYq0RrDAcYMsXAY73iZpPsEcAQDmKbH21LkwoClU";
    const char *B5 = "9RrUJSYZnMla/pQdgOxd7/PjRCpbCg==";
    const char *CRC = "=miZp";
    const char *FTR = "-----END PGP PUBLIC KEY BLOCK-----";
    const char *FTR2 = "-----END PGP WEIRD KEY BLOCK-----";
    char        b64[1024];
    char        msg[1024];
    int         b64len = 0;
    int         len = 0;

    /* fill the body with normal \n line endings */
    b64len = snprintf(b64, sizeof(b64), "%s\n%s\n%s\n%s\n%s", B1, B2, B3, B4, B5);
    assert_true((b64len > 0) && (b64len < (int) sizeof(b64)));

    /* try normal message */
    len = snprintf(msg, sizeof(msg), "%s\n\n%s\n%s\n%s\n", HDR, b64, CRC, FTR);
    assert_true(try_dearmor(msg, len));

    /* no empty line after the headers, now accepted, see #1289 */
    len = snprintf(msg, sizeof(msg), "%s\n%s\n%s\n%s\n", HDR, b64, CRC, FTR);
    assert_true(try_dearmor(msg, len));

    /* \r\n line ending */
    len = snprintf(msg, sizeof(msg), "%s\r\n\r\n%s\r\n%s\r\n%s\r\n", HDR, b64, CRC, FTR);
    assert_true(try_dearmor(msg, len));

    /* mixed line ending */
    len = snprintf(msg, sizeof(msg), "%s\r\n\n%s\r\n%s\n%s\r\n", HDR, b64, CRC, FTR);
    assert_true(try_dearmor(msg, len));

    /* stray carriage returns before each line ending: files round-tripped
     * through windows text mode may end up with them */
    len = snprintf(msg, sizeof(msg), "%s\r\r\n\n%s\n%s\n%s\n", HDR, b64, CRC, FTR);
    assert_true(try_dearmor(msg, len));
    /* every line ending damaged */
    len =
      snprintf(msg, sizeof(msg), "%s\r\r\n\r\r\n%s\r\r\n%s\r\r\n%s\r\r\n", HDR, b64, CRC, FTR);
    assert_true(try_dearmor(msg, len));
    /* stray carriage return only in the middle of the message */
    len = snprintf(msg, sizeof(msg), "%s\n\n%s\r\n%s\r\n%s\n", HDR, b64, CRC, FTR);
    assert_true(try_dearmor(msg, len));

    /* extra line before the footer */
    len = snprintf(msg, sizeof(msg), "%s\n\n%s\n%s\n\n%s\n", HDR, b64, CRC, FTR);
    assert_true(try_dearmor(msg, len));

    /* extra spaces after the header: allowed by RFC */
    len = snprintf(msg, sizeof(msg), "%s  \t  \n\n%s\n%s\n%s\n", HDR, b64, CRC, FTR);
    assert_true(try_dearmor(msg, len));

    /* extra spaces after the footer: allowed by RFC as well */
    len = snprintf(msg, sizeof(msg), "%s\n\n%s\n%s\n%s \n", HDR, b64, CRC, FTR);
    assert_true(try_dearmor(msg, len));
    len = snprintf(msg, sizeof(msg), "%s\n\n%s\n%s\n%s\t\n", HDR, b64, CRC, FTR);
    assert_true(try_dearmor(msg, len));
    len = snprintf(msg, sizeof(msg), "%s\n\n%s\n%s\n%s\t\t     \t\t \n", HDR, b64, CRC, FTR);
    assert_true(try_dearmor(msg, len));

    /* invalid footer */
    len = snprintf(msg, sizeof(msg), "%s\n\n%s\n%s\n%s\n", HDR, b64, CRC, FTR2);
    assert_false(try_dearmor(msg, len));

    /* extra spaces or tabs before the footer - allow it, see issue #2199 */
    len = snprintf(msg, sizeof(msg), "%s\n\n%s\n%s\n  %s\n", HDR, b64, CRC, FTR);
    assert_true(try_dearmor(msg, len));
    len = snprintf(msg, sizeof(msg), "%s\n\n%s\n%s\n\t\t %s\n", HDR, b64, CRC, FTR);
    assert_true(try_dearmor(msg, len));

    /* blank or whitespace-only line between the data and the CRC line, as
     * Microsoft Outlook adds to inline PGP blocks - allow it, see issue #2642 */
    len = snprintf(msg, sizeof(msg), "%s\n\n%s\n\n%s\n%s\n", HDR, b64, CRC, FTR);
    assert_true(try_dearmor(msg, len));
    len = snprintf(msg, sizeof(msg), "%s\n\n%s\n  \t \n%s\n%s\n", HDR, b64, CRC, FTR);
    assert_true(try_dearmor(msg, len));
    /* no empty line between crc and footer - FAIL */
    len = snprintf(msg, sizeof(msg), "%s\n\n%s\n%s%s\n", HDR, b64, CRC, FTR);
    assert_false(try_dearmor(msg, len));
    /* extra chars before the footer - FAIL */
    len = snprintf(msg, sizeof(msg), "%s\n\n%s\n%s\n11111%s\n", HDR, b64, CRC, FTR);
    assert_false(try_dearmor(msg, len));

    /* cut out or extended b64 padding */
    len = snprintf(msg, sizeof(msg), "%s\n\n%.*s\n%s\n%s\n", HDR, b64len - 1, b64, CRC, FTR);
    assert_false(try_dearmor(msg, len));
    len = snprintf(msg, sizeof(msg), "%s\n\n%.*s\n%s\n%s\n", HDR, b64len - 2, b64, CRC, FTR);
    assert_false(try_dearmor(msg, len));
    len = snprintf(msg, sizeof(msg), "%s\n\n%s==\n%s\n%s\n", HDR, b64, CRC, FTR);
    assert_false(try_dearmor(msg, len));

    /* invalid chars in b64 data */
    char old = b64[30];
    b64[30] = '?';
    len = snprintf(msg, sizeof(msg), "%s\n\n%s\n%s\n%s\n", HDR, b64, CRC, FTR);
    assert_false(try_dearmor(msg, len));
    b64[30] = old;

    /* modified/malformed crc (should be accepted now, see #1401) */
    len = snprintf(msg, sizeof(msg), "%s\n\n%s\n=miZq\n%s\n", HDR, b64, FTR);
    assert_true(try_dearmor(msg, len));
    len = snprintf(msg, sizeof(msg), "%s\n\n%s\nmiZp\n%s\n", HDR, b64, FTR);
    assert_false(try_dearmor(msg, len));
    len = snprintf(msg, sizeof(msg), "%s\n\n%s\n==miZp\n%s\n", HDR, b64, FTR);
    assert_false(try_dearmor(msg, len));
    len = snprintf(msg, sizeof(msg), "%s\n\n%s\n=miZpp\n%s\n", HDR, b64, FTR);
    assert_false(try_dearmor(msg, len));
    /* missing crc */
    len = snprintf(msg, sizeof(msg), "%s\n\n%s\n\n%s\n", HDR, b64, FTR);
    assert_true(try_dearmor(msg, len));
}

static void
add_openpgp_layers(
  const char *msg, pgp_dest_t &pgpdst, int compr, int encr, rnp::SecurityContext &global_ctx)
{
    pgp_source_t src = {};
    pgp_dest_t   dst = {};

    assert_rnp_success(init_mem_src(&src, msg, strlen(msg), false));
    assert_rnp_success(init_mem_dest(&dst, NULL, 0));
    assert_rnp_success(rnp_wrap_src(src, dst, "message.txt", time(NULL)));
    src.close();
    assert_rnp_success(init_mem_src(&src, mem_dest_own_memory(&dst), dst.writeb, true));
    dst_close(&dst, false);

    /* add compression layers */
    const int algs = bzip2_enabled() ? 3 : 2;
    for (int i = 0; i < compr; i++) {
        pgp_compression_type_t alg = (pgp_compression_type_t)((i % algs) + 1);
        assert_rnp_success(init_mem_dest(&dst, NULL, 0));
        assert_rnp_success(rnp_compress_src(src, dst, alg, 9));
        src.close();
        assert_rnp_success(init_mem_src(&src, mem_dest_own_memory(&dst), dst.writeb, true));
        dst_close(&dst, false);
    }

    /* add encryption layers */
    for (int i = 0; i < encr; i++) {
        assert_rnp_success(init_mem_dest(&dst, NULL, 0));
        assert_rnp_success(rnp_raw_encrypt_src(src, dst, "password", global_ctx));
        src.close();
        assert_rnp_success(init_mem_src(&src, mem_dest_own_memory(&dst), dst.writeb, true));
        dst_close(&dst, false);
    }

    assert_rnp_success(init_mem_dest(&pgpdst, NULL, 0));
    assert_rnp_success(dst_write_src(&src, &pgpdst));
    src.close();
}

TEST_F(rnp_tests, test_stream_deep_packet_nesting)
{
    const char *message = "message";
    pgp_dest_t  dst = {};

    /* add 30 compression layers and 2 encryption - must fail */
    add_openpgp_layers(message, dst, 30, 2, global_ctx);
#ifdef DUMP_TEST_CASE
    /* remove ifdef if you want to write it to stdout */
    pgp_source_t src = {};
    assert_rnp_success(init_mem_src(&src, mem_dest_get_memory(&dst), dst.writeb, false));
    pgp_dest_t outdst = {};
    assert_rnp_success(init_stdout_dest(&outdst));
    assert_rnp_success(rnp_armor_source(&src, &outdst, PGP_ARMORED_MESSAGE));
    dst_close(&outdst, false);
    src.close();
#endif
    /* decrypt it via FFI for less code */
    rnp_ffi_t ffi = NULL;
    rnp_ffi_create(&ffi, "GPG", "GPG");
    assert_rnp_success(
      rnp_ffi_set_pass_provider(ffi, ffi_string_password_provider, (void *) "password"));

    rnp_input_t input = NULL;
    assert_rnp_success(rnp_input_from_memory(
      &input, (const uint8_t *) mem_dest_get_memory(&dst), dst.writeb, false));
    rnp_output_t output = NULL;
    assert_rnp_success(rnp_output_to_memory(&output, 0));
    assert_rnp_failure(rnp_decrypt(ffi, input, output));
    rnp_input_destroy(input);
    rnp_output_destroy(output);
    dst_close(&dst, false);

    /* add  27 compression & 4 encryption layers - must succeed */
    add_openpgp_layers("message", dst, 27, 4, global_ctx);
#ifdef DUMP_TEST_CASE
    /* remove ifdef if you want to write it to stdout */
    assert_rnp_success(init_mem_src(&src, mem_dest_get_memory(&dst), dst.writeb, false));
    assert_rnp_success(init_stdout_dest(&outdst));
    assert_rnp_success(rnp_armor_source(&src, &outdst, PGP_ARMORED_MESSAGE));
    dst_close(&outdst, false);
    src.close();
#endif
    /* decrypt it via FFI for less code */
    assert_rnp_success(rnp_input_from_memory(
      &input, (const uint8_t *) mem_dest_get_memory(&dst), dst.writeb, false));
    assert_rnp_success(rnp_output_to_memory(&output, 0));
    assert_rnp_success(rnp_decrypt(ffi, input, output));
    rnp_input_destroy(input);
    /* check output */
    uint8_t *buf = NULL;
    size_t   len = 0;
    assert_rnp_success(rnp_output_memory_get_buf(output, &buf, &len, false));
    assert_int_equal(strlen(message), len);
    assert_int_equal(memcmp(buf, message, len), 0);

    rnp_output_destroy(output);
    dst_close(&dst, false);

    rnp_ffi_destroy(ffi);
}

static bool
src_reader_generator(pgp_source_t *, void *buf, size_t len, size_t *read)
{
    *read = len;
    for (; len; buf = ((uint8_t *) buf) + 1, len--) {
        *(uint8_t *) buf = len & 0x7F;
    }
    return true;
}

TEST_F(rnp_tests, test_stream_cache)
{
    pgp_source_t src = {0};
    uint8_t      sample[sizeof(src.cache->buf)];
    size_t       samplesize = sizeof(sample);
    assert_true(src_reader_generator(NULL, sample, samplesize, &samplesize));
    assert_int_equal(sizeof(sample), samplesize);

    init_src_common(&src, 0);
    int8_t *buf = (int8_t *) src.cache->buf;
    src.raw_read = src_reader_generator;
    size_t len = sizeof(src.cache->buf);

    // empty cache, pos=0
    memset(src.cache->buf, 0xFF, len);
    src.cache->pos = 0;
    src.cache->len = 0;
    assert_true(src.peek_eq(NULL, len));
    assert_false(memcmp(buf, sample, samplesize));

    // empty cache, pos is somewhere in the middle
    memset(src.cache->buf, 0xFF, len);
    src.cache->pos = 100;
    src.cache->len = 100;
    assert_true(src.peek_eq(NULL, len));
    assert_false(memcmp(buf, sample, samplesize));

    // empty cache, pos=max
    memset(src.cache->buf, 0xFF, len);
    src.cache->pos = len;
    src.cache->len = len;
    assert_true(src.peek_eq(NULL, len));
    assert_false(memcmp(buf, sample, samplesize));

    // cache has some data in the middle
    src.cache->pos = 128; // sample boundary
    src.cache->len = 300;
    memset(src.cache->buf, 0xFF, src.cache->pos);
    memset(src.cache->buf + src.cache->len, 0xFF, len - src.cache->len);
    assert_true(src.peek_eq(NULL, len));
    assert_false(memcmp(buf, sample, samplesize));

    // cache has some data starting from pos until the end
    src.cache->pos = 128; // sample boundary
    src.cache->len = len;
    memset(src.cache->buf, 0xFF, src.cache->pos);
    assert_true(src.peek_eq(NULL, len));
    assert_false(memcmp(buf, sample, samplesize));

    // cache is almost full
    src.cache->pos = 0;
    src.cache->len = len - 1;
    src.cache->buf[len - 1] = 0xFF;
    assert_true(src.peek_eq(NULL, len));
    assert_false(memcmp(buf, sample, samplesize));

    // cache is full
    src.cache->pos = 0;
    src.cache->len = len;
    memset(src.cache->buf, 0xFF, src.cache->pos);
    memset(src.cache->buf + src.cache->len, 0xFF, len - src.cache->len);
    assert_true(src.peek_eq(NULL, len));
    assert_false(memcmp(buf, sample, samplesize));

    src.close();
}

TEST_F(rnp_tests, test_stream_signature_deterministic)
{
    /* Signing the same data with the same key and the same subpackets
     * (including a notation data subpacket) must produce identical
     * signature material. The notation's flag octets were not fully
     * initialized, which made the result depend on heap contents. */
    rnp::KeyStore secring("data/test_stream_signatures/sec.asc", global_ctx);
    assert_true(secring.load());
    /* select the RSA secret signing key from the keyring */
    rnp::Key *key = nullptr;
    for (auto &k : secring.keys) {
        if (k.is_secret() && (k.alg() == PGP_PKA_RSA)) {
            key = &k;
            break;
        }
    }
    assert_non_null(key);
    pgp_password_provider_t pswd_prov(rnp_password_provider_string, (void *) "password");
    assert_true(key->unlock(pswd_prov));

    uint8_t msgdata[32] = {0};
    global_ctx.rng.get(msgdata, sizeof(msgdata));

    pgp::pkt::Signature sigs[2];
    /* fixed creation time: the two iterations must differ in nothing but heap state */
    uint32_t create = time(NULL);
    for (int i = 0; i < 2; i++) {
        pgp::pkt::Signature sig;
        sig.version = PGP_V4;
        sig.halg = PGP_HASH_SHA256;
        sig.palg = key->alg();
        sig.set_type(PGP_SIG_BINARY);
        sig.set_keyfp(key->fp());
        sig.set_keyid(key->keyid());
        sig.set_creation(create);
        sig.set_expiration(0);
        sig.add_notation("test@example.com", "determinism", true);
        sig.fill_hashed_data();

        auto hash = rnp::Hash::create(PGP_HASH_SHA256);
        hash->add(msgdata, sizeof(msgdata));
        signature_calculate(sig, *key->material(), *hash, global_ctx, NULL);
        sigs[i] = std::move(sig);
    }

    /* notation flag octets: only bit 7 of the first octet is defined and set,
     * the remaining octets must be zero (they were uninitialized heap before) */
    for (auto &subpkt : sigs[0].subpkts.items) {
        if (subpkt->type() != pgp::pkt::sigsub::Type::NotationData) {
            continue;
        }
        const auto &data = subpkt->data();
        assert_int_equal(data[0], 0x80);
        assert_int_equal(data[1], 0);
        assert_int_equal(data[2], 0);
        assert_int_equal(data[3], 0);
    }

    auto m1 = sigs[0].write(false);
    auto m2 = sigs[1].write(false);
    assert_int_equal(m1.size(), m2.size());
    assert_true(memcmp(m1.data(), m2.data(), m1.size()) == 0);
}

typedef struct test_stream_dest_state_t {
    size_t writes;
    size_t closes;
    bool   discard;
    size_t fail_after;
} test_stream_dest_state_t;

static rnp_result_t
test_stream_dest_write(pgp_dest_t *dst, const void *buf, size_t len)
{
    auto *state = static_cast<test_stream_dest_state_t *>(dst->param);
    state->writes++;
    if (state->writes > state->fail_after) {
        return RNP_ERROR_WRITE;
    }
    return RNP_SUCCESS;
}

static void
test_stream_dest_close(pgp_dest_t *dst, bool discard)
{
    auto *state = static_cast<test_stream_dest_state_t *>(dst->param);
    state->closes++;
    state->discard = discard;
}

TEST_F(rnp_tests, test_stream_write_pipeline_close)
{
    rnp::KeyStore secring("data/test_key_validity/alice-sign-sub-sec.pgp", global_ctx);
    assert_true(secring.load());
    rnp::Key *key = nullptr;
    for (auto &k : secring.keys) {
        if (k.is_primary() && k.is_secret()) {
            key = &k;
            break;
        }
    }
    assert_non_null(key);
    pgp_password_provider_t prov(string_copy_password_callback, (void *) "password");
    assert_true(key->unlock(prov));
    rnp::KeyProvider key_prov;

    const char *msg = "stream pipeline close and failure test message";

    for (int pass = 0; pass < 2; pass++) {
        bool                     fail = pass == 1;
        test_stream_dest_state_t state = {0, 0, false, fail ? 0 : SIZE_MAX};
        pgp_dest_t               dst = {};
        dst.write = test_stream_dest_write;
        dst.close = test_stream_dest_close;
        dst.param = &state;
        dst.no_cache = true;
        dst.type = PGP_STREAM_NULL;

        rnp_ctx_t ctx(global_ctx, key_prov, prov);
        ctx.armor = true;
        ctx.zalg = PGP_C_ZLIB;
        ctx.zlevel = 6;
        rnp_signer_info_t signer{};
        signer.key = key;
        signer.halg = PGP_HASH_SHA256;
        ctx.signers.push_back(signer);

        pgp_source_t src = {};
        assert_rnp_success(init_mem_src(&src, msg, strlen(msg), false));
        rnp_result_t ret = rnp_sign_src(ctx, src, dst);
        src.close();
        /* the externally owned output handle must never be closed by the pipeline */
        assert_int_equal(state.closes, 0);
        assert_true(state.writes > 0);
        if (fail) {
            assert_rnp_failure(ret);
        } else {
            assert_rnp_success(ret);
        }
    }
}

TEST_F(rnp_tests, test_stream_interleaved_signed_encrypted_layers)
{
    rnp::KeyStore secring("data/test_key_validity/alice-sign-sub-sec.pgp", global_ctx);
    assert_true(secring.load());
    rnp::Key *key = nullptr;
    for (auto &k : secring.keys) {
        if (k.is_primary() && k.is_secret()) {
            key = &k;
            break;
        }
    }
    assert_non_null(key);
    pgp_password_provider_t prov(rnp_password_provider_string, (void *) "password");
    assert_true(key->unlock(prov));
    rnp::KeyProvider key_prov;

    auto sign_layer = [&](const std::vector<uint8_t> &in, bool no_wrap) {
        rnp_ctx_t ctx(global_ctx, key_prov, prov);
        ctx.halg = PGP_HASH_SHA256;
        ctx.zlevel = 0;
        ctx.no_wrap = no_wrap;
        rnp_signer_info_t signer{};
        signer.key = key;
        signer.halg = PGP_HASH_SHA256;
        ctx.signers.push_back(signer);

        pgp_source_t src = {};
        EXPECT_EQ(init_mem_src(&src, in.data(), in.size(), false), RNP_SUCCESS);
        pgp_dest_t dst = {};
        EXPECT_EQ(init_mem_dest(&dst, NULL, 0), RNP_SUCCESS);
        EXPECT_EQ(rnp_sign_src(ctx, src, dst), RNP_SUCCESS);
        std::vector<uint8_t> out;
        if (dst.writeb) {
            const uint8_t *mem = (const uint8_t *) mem_dest_get_memory(&dst);
            out.assign(mem, mem + dst.writeb);
        }
        src.close();
        dst_close(&dst, true);
        EXPECT_FALSE(out.empty());
        return out;
    };

    auto encrypt_layer = [&](const std::vector<uint8_t> &in) {
        rnp_ctx_t ctx(global_ctx, key_prov, prov);
        ctx.ealg = PGP_SA_AES_256;
        ctx.ealg_explicit = true;
        ctx.zlevel = 0;
        ctx.no_wrap = true;
        EXPECT_EQ(
          ctx.add_encryption_password("password", PGP_HASH_SHA256, PGP_SA_AES_256, 1000),
          RNP_SUCCESS);

        pgp_source_t src = {};
        EXPECT_EQ(init_mem_src(&src, in.data(), in.size(), false), RNP_SUCCESS);
        pgp_dest_t dst = {};
        EXPECT_EQ(init_mem_dest(&dst, NULL, 0), RNP_SUCCESS);
        EXPECT_EQ(rnp_encrypt_sign_src(ctx, src, dst), RNP_SUCCESS);
        std::vector<uint8_t> out;
        if (dst.writeb) {
            const uint8_t *mem = (const uint8_t *) mem_dest_get_memory(&dst);
            out.assign(mem, mem + dst.writeb);
        }
        src.close();
        dst_close(&dst, true);
        EXPECT_FALSE(out.empty());
        return out;
    };

    const std::string    msg = "interleaved encrypted and signed layers";
    std::vector<uint8_t> data(msg.begin(), msg.end());
    /* encrypted(signed(encrypted(signed(literal)))) */
    data = sign_layer(data, false);
    data = encrypt_layer(data);
    data = sign_layer(data, true);
    data = encrypt_layer(data);

    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_true(import_all_keys(ffi, "data/test_key_validity/alice-sign-sub-sec.pgp"));
    assert_rnp_success(
      rnp_ffi_set_pass_provider(ffi, ffi_string_password_provider, (void *) "password"));
    rnp_input_t input = NULL;
    assert_rnp_success(rnp_input_from_memory(&input, data.data(), data.size(), false));
    rnp_output_t output = NULL;
    assert_rnp_success(rnp_output_to_memory(&output, 0));
    rnp_op_verify_t verify = NULL;
    assert_rnp_success(rnp_op_verify_create(&verify, ffi, input, output));
    assert_rnp_success(rnp_op_verify_execute(verify));

    size_t sigcount = 0;
    assert_rnp_success(rnp_op_verify_get_signature_count(verify, &sigcount));
    assert_int_equal(sigcount, 2);
    for (size_t i = 0; i < sigcount; i++) {
        rnp_op_verify_signature_t sig = NULL;
        assert_rnp_success(rnp_op_verify_get_signature_at(verify, i, &sig));
        assert_rnp_success(rnp_op_verify_signature_get_status(sig));
    }
    uint8_t *plain = NULL;
    size_t   plen = 0;
    assert_rnp_success(rnp_output_memory_get_buf(output, &plain, &plen, false));
    assert_int_equal(plen, msg.size());
    assert_memory_equal(plain, msg.data(), msg.size());
    rnp_op_verify_destroy(verify);
    rnp_input_destroy(input);
    rnp_output_destroy(output);
    rnp_ffi_destroy(ffi);
}

TEST_F(rnp_tests, test_stream_partial_init_failure_cleanup)
{
    /* Partial-length literal and compressed packet headers with no body: the
     * partial reader is allocated and then the init fails and must release it. */
    const uint8_t headers[][2] = {{0xCB, 0x89}, {0xC8, 0x89}};
    for (size_t idx = 0; idx < sizeof(headers) / sizeof(headers[0]); idx++) {
        pgp_source_t readsrc = {};
        assert_rnp_success(init_mem_src(&readsrc, headers[idx], sizeof(headers[idx]), false));
        pgp_source_t src = {};
        if (idx == 0) {
            assert_rnp_failure(init_literal_src(&src, &readsrc));
        } else {
            assert_rnp_failure(init_compressed_src(&src, &readsrc, nullptr, nullptr));
        }
        /* Closing an already-closed handle is a no-op and must not double free. */
        src.close();
        readsrc.close();
    }
}

static uint32_t
ref_crc24(const uint8_t *data, size_t len)
{
    uint32_t crc = 0xB704CE;
    for (size_t i = 0; i < len; i++) {
        crc ^= (uint32_t) data[i] << 16;
        for (int bit = 0; bit < 8; bit++) {
            if (crc & 0x800000) {
                crc = ((crc << 1) ^ 0x864CFB) & 0xFFFFFF;
            } else {
                crc = (crc << 1) & 0xFFFFFF;
            }
        }
    }
    return crc;
}

static std::string
ref_base64(const uint8_t *data, size_t len)
{
    static const char tbl[] =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    size_t      i = 0;
    while (i + 3 <= len) {
        uint32_t t = ((uint32_t) data[i] << 16) | ((uint32_t) data[i + 1] << 8) | data[i + 2];
        i += 3;
        out += tbl[(t >> 18) & 0x3f];
        out += tbl[(t >> 12) & 0x3f];
        out += tbl[(t >> 6) & 0x3f];
        out += tbl[t & 0x3f];
    }
    if (i < len) {
        uint32_t t = (uint32_t) data[i] << 16;
        if (i + 1 < len) {
            t |= (uint32_t) data[i + 1] << 8;
        }
        out += tbl[(t >> 18) & 0x3f];
        out += tbl[(t >> 12) & 0x3f];
        if (i + 1 < len) {
            out += tbl[(t >> 6) & 0x3f];
            out += '=';
        } else {
            out += "==";
        }
    }
    return out;
}

static std::string
ref_armor_message(const std::vector<uint8_t> &data)
{
    std::string body = ref_base64(data.data(), data.size());
    std::string out = "-----BEGIN PGP MESSAGE-----\r\n\r\n";
    for (size_t pos = 0; pos < body.size(); pos += 76) {
        out.append(body, pos, 76);
        out += "\r\n";
    }
    uint32_t crc = ref_crc24(data.data(), data.size());
    uint8_t  crcb[3] = {(uint8_t)(crc >> 16), (uint8_t)(crc >> 8), (uint8_t) crc};
    out += '=';
    out += ref_base64(crcb, sizeof(crcb));
    out += "\r\n-----END PGP MESSAGE-----\r\n";
    return out;
}

static std::string
armor_message(const std::vector<uint8_t> &data)
{
    pgp_source_t src = {};
    pgp_dest_t   dst = {};
    uint8_t      dummy = 0;
    if (init_mem_src(&src, data.empty() ? &dummy : data.data(), data.size(), false) !=
        RNP_SUCCESS) {
        return "";
    }
    if (init_mem_dest(&dst, NULL, 0) != RNP_SUCCESS) {
        src.close();
        return "";
    }
    if (rnp_armor_source(&src, &dst, PGP_ARMORED_MESSAGE) != RNP_SUCCESS) {
        src.close();
        dst_close(&dst, true);
        return "";
    }
    std::string res;
    if (dst.writeb) {
        res.assign((const char *) mem_dest_get_memory(&dst), dst.writeb);
    }
    src.close();
    dst_close(&dst, true);
    return res;
}

static bool
dearmor_message(const std::string &armored, std::vector<uint8_t> &data)
{
    pgp_source_t src = {};
    pgp_dest_t   dst = {};
    if (init_mem_src(&src, armored.data(), armored.size(), false) != RNP_SUCCESS) {
        return false;
    }
    if (init_mem_dest(&dst, NULL, 0) != RNP_SUCCESS) {
        src.close();
        return false;
    }
    rnp_result_t res = rnp_dearmor_source(&src, &dst);
    if (res == RNP_SUCCESS) {
        data.clear();
        if (dst.writeb) {
            const uint8_t *mem = (const uint8_t *) mem_dest_get_memory(&dst);
            data.assign(mem, mem + dst.writeb);
        }
    }
    src.close();
    dst_close(&dst, true);
    return res == RNP_SUCCESS;
}

TEST_F(rnp_tests, test_stream_crc24_simd)
{
    /* known CRC-24/OpenPGP check value */
    const char *check = "123456789";
    auto        crc = rnp::CRC24_RNP::create();
    crc->add(check, strlen(check));
    auto got = crc->finish();
    assert_int_equal(got[0], 0x21);
    assert_int_equal(got[1], 0xcf);
    assert_int_equal(got[2], 0x02);

    /* deterministic data covering scalar, SIMD block and tail lengths */
    std::vector<uint8_t> data(70000);
    uint32_t             x = 0x13579bdfu;
    for (auto &b : data) {
        x = x * 1664525u + 1013904223u;
        b = (uint8_t)(x >> 24);
    }
    static const size_t lengths[] = {0,   1,   2,   3,    15,   16,   17,    31,   32,
                                     33,  63,  64,  65,   76,   77,   127,   128,  129,
                                     255, 256, 257, 4095, 4096, 4097, 12000, 65535};
    for (size_t len : lengths) {
        uint32_t expected = ref_crc24(data.data(), len);
        auto     one = rnp::CRC24_RNP::create();
        one->add(data.data(), len);
        auto r = one->finish();
        assert_int_equal((uint32_t)(r[0] << 16) | ((uint32_t) r[1] << 8) | r[2], expected);
        if (len > 1) {
            auto split = rnp::CRC24_RNP::create();
            split->add(data.data(), len / 2);
            split->add(data.data() + len / 2, len - len / 2);
            auto r2 = split->finish();
            assert_int_equal((uint32_t)(r2[0] << 16) | ((uint32_t) r2[1] << 8) | r2[2],
                             expected);
        }
    }
}

TEST_F(rnp_tests, test_stream_armor_simd_roundtrip)
{
    static const size_t sizes[] = {0,    1,    2,    3,     4,     55,    56,    57,   58,
                                   75,   76,   77,   113,   114,   115,   255,   256,  257,
                                   4095, 4096, 4097, 16383, 16384, 16385, 65535, 65536};
    for (size_t idx = 0; idx < sizeof(sizes) / sizeof(sizes[0]); idx++) {
        const size_t         len = sizes[idx];
        std::vector<uint8_t> data(len);
        uint32_t             x = 0x2468ace1u + (uint32_t) idx;
        for (auto &b : data) {
            x = x * 1664525u + 1013904223u;
            b = (uint8_t)(x >> 24);
        }
        if (len) {
            data[0] = 0x00; /* keep the CRC footer in the output */
        }
        std::string expected = ref_armor_message(data);
        std::string armored = armor_message(data);
        assert_true(armored == expected);

        std::vector<uint8_t> decoded;
        assert_true(dearmor_message(armored, decoded));
        assert_true(decoded == data);

        /* LF-only line endings exercise the same decoder paths */
        std::string lf;
        lf.reserve(armored.size());
        for (char c : armored) {
            if (c != '\r') {
                lf += c;
            }
        }
        decoded.clear();
        assert_true(dearmor_message(lf, decoded));
        assert_true(decoded == data);
    }
}

typedef struct stream_pipeline_src_state_t {
    const uint8_t *data;
    size_t         size;
    size_t         pos;
    size_t         fail_at;
} stream_pipeline_src_state_t;

static bool
stream_pipeline_src_read(pgp_source_t *src, void *buf, size_t len, size_t *read)
{
    auto *state = static_cast<stream_pipeline_src_state_t *>(src->param);
    if (state->pos >= state->fail_at) {
        return false;
    }
    size_t left = std::min(len, state->fail_at - state->pos);
    left = std::min(left, state->size - state->pos);
    if (!left) {
        *read = 0;
        return true;
    }
    memcpy(buf, state->data + state->pos, left);
    state->pos += left;
    *read = left;
    return true;
}

typedef struct stream_pipeline_dst_state_t {
    size_t writes;
    size_t fail_after;
    size_t bytes;
} stream_pipeline_dst_state_t;

static rnp_result_t
stream_pipeline_dst_write(pgp_dest_t *dst, const void *buf, size_t len)
{
    auto *state = static_cast<stream_pipeline_dst_state_t *>(dst->param);
    if (state->writes++ >= state->fail_after) {
        return RNP_ERROR_WRITE;
    }
    state->bytes += len;
    return RNP_SUCCESS;
}

static bool
stream_pipeline_fail_writer(void *app_ctx, const void *buf, size_t len)
{
    return false;
}

static void
stream_pipeline_write_file(const char *path, const std::vector<uint8_t> &data)
{
    pgp_dest_t dst = {};
    assert_rnp_success(init_file_dest(&dst, path, true));
    dst_write(&dst, data.data(), data.size());
    assert_rnp_success(dst_finish(&dst));
    dst_close(&dst, false);
}

TEST_F(rnp_tests, test_multithread_stream_pipeline_adapters)
{
    /* Memory sources/destinations are never pipelined, and file sources need
     * a known size above the threshold. */
    pgp_source_t src = {};
    src.type = PGP_STREAM_FILE;
    src.knownsize = true;
    src.size = rnp::STREAM_PIPELINE_MIN_INPUT_SIZE - 1;
    assert_false(rnp::pipeline_source_eligible(src));
    src.size = rnp::STREAM_PIPELINE_MIN_INPUT_SIZE;
    assert_true(rnp::pipeline_source_eligible(src));
    src.knownsize = false;
    assert_false(rnp::pipeline_source_eligible(src));
    src.knownsize = true;
    src.type = PGP_STREAM_MEMORY;
    assert_false(rnp::pipeline_source_eligible(src));
    src.type = PGP_STREAM_STDIN;
    assert_true(rnp::pipeline_source_eligible(src));
    src.type = PGP_STREAM_FILE;
    src.error_ = true;
    assert_false(rnp::pipeline_source_eligible(src));

    pgp_dest_t dst = {};
    assert_false(rnp::pipeline_dest_eligible(dst));
    dst.write = stream_pipeline_dst_write;
    assert_false(rnp::pipeline_dest_eligible(dst));
    dst.type = PGP_STREAM_MEMORY;
    assert_false(rnp::pipeline_dest_eligible(dst));
    dst.type = PGP_STREAM_FILE;
    assert_true(rnp::pipeline_dest_eligible(dst));
    dst.type = PGP_STREAM_STDOUT;
    assert_true(rnp::pipeline_dest_eligible(dst));

    /* Data for the adapter round trips. */
    std::vector<uint8_t> data(300000);
    for (size_t i = 0; i < data.size(); i++) {
        data[i] = static_cast<uint8_t>((i * 131 + (i >> 8) * 17) & 0xff);
    }
    const size_t chunk_sizes[] = {1, 777, rnp::STREAM_PIPELINE_BUFFER_SIZE, 100003, 65000};

    /* Prefetch source returns the same bytes as the underlying source. */
    pgp_source_t memsrc = {};
    assert_rnp_success(init_mem_src(&memsrc, data.data(), data.size(), false));
    auto psrc = rnp::PipelineSource::create(memsrc);
    assert_non_null(psrc.get());
    std::vector<uint8_t> prefetched;
    std::vector<uint8_t> readbuf(4096);
    for (size_t iter = 0;; iter++) {
        size_t got = 0;
        assert_true(psrc->src().read(
          readbuf.data(), std::min(readbuf.size(), chunk_sizes[iter % 5]), &got));
        if (!got) {
            break;
        }
        prefetched.insert(prefetched.end(), readbuf.begin(), readbuf.begin() + got);
    }
    assert_int_equal(prefetched.size(), data.size());
    assert_true(memcmp(prefetched.data(), data.data(), data.size()) == 0);
    psrc->close();
    assert_true(memsrc.eof());
    memsrc.close();

    /* Output pipeline produces the same bytes as writing to the destination. */
    pgp_dest_t memdst = {};
    assert_rnp_success(init_mem_dest(&memdst, NULL, 0));
    auto pdst = rnp::PipelineDest::create(memdst);
    assert_non_null(pdst.get());
    for (size_t pos = 0, iter = 0; pos < data.size(); iter++) {
        size_t chunk = std::min(chunk_sizes[iter % 5], data.size() - pos);
        dst_write(&pdst->dst(), data.data() + pos, chunk);
        assert_rnp_success(pdst->dst().werr);
        pos += chunk;
    }
    assert_rnp_success(pdst->finish());
    assert_int_equal(memdst.writeb, data.size());
    assert_true(memcmp(mem_dest_get_memory(&memdst), data.data(), data.size()) == 0);
    pdst.reset();
    dst_close(&memdst, true);

    /* An error of the underlying source is reported after the buffered data. */
    const size_t                fail_at = 2 * rnp::STREAM_PIPELINE_BUFFER_SIZE;
    std::vector<uint8_t>        faildata(fail_at + 100000, 0x42);
    stream_pipeline_src_state_t sstate = {faildata.data(), faildata.size(), 0, fail_at};
    pgp_source_t                failsrc = {};
    assert_true(init_src_common(&failsrc, 0));
    failsrc.raw_read = stream_pipeline_src_read;
    failsrc.param = &sstate;
    failsrc.type = PGP_STREAM_FILE;
    failsrc.size = faildata.size();
    failsrc.knownsize = true;
    auto psrc_fail = rnp::PipelineSource::create(failsrc);
    assert_non_null(psrc_fail.get());
    std::vector<uint8_t> delivered;
    bool                 ok = true;
    for (;;) {
        size_t got = 0;
        if (!psrc_fail->src().read(readbuf.data(), readbuf.size(), &got)) {
            ok = false;
            break;
        }
        if (!got) {
            break;
        }
        delivered.insert(delivered.end(), readbuf.begin(), readbuf.begin() + got);
    }
    assert_false(ok);
    assert_true(psrc_fail->src().error());
    assert_int_equal(delivered.size(), fail_at);
    assert_true(memcmp(delivered.data(), faildata.data(), fail_at) == 0);
    psrc_fail.reset();
    failsrc.close();

    /* An error of the underlying destination is propagated by finish() and by
     * later writes, and stops the worker. */
    stream_pipeline_dst_state_t dstate = {0, 1, 0};
    pgp_dest_t                  faildst = {};
    faildst.write = stream_pipeline_dst_write;
    faildst.param = &dstate;
    faildst.type = PGP_STREAM_FILE;
    faildst.no_cache = true;
    auto pdst_fail = rnp::PipelineDest::create(faildst);
    assert_non_null(pdst_fail.get());
    std::vector<uint8_t> outdata(20 * rnp::STREAM_PIPELINE_BUFFER_SIZE, 0x5a);
    for (size_t pos = 0; pos < outdata.size(); pos += rnp::STREAM_PIPELINE_BUFFER_SIZE) {
        dst_write(&pdst_fail->dst(), outdata.data() + pos, rnp::STREAM_PIPELINE_BUFFER_SIZE);
        if (pdst_fail->dst().werr) {
            break;
        }
    }
    assert_rnp_failure(pdst_fail->finish());
    assert_int_equal(dstate.writes, 2);
    pdst_fail.reset();

    /* A failure reported before any queued data is still returned by finish(). */
    stream_pipeline_dst_state_t dstate2 = {0, 0, 0};
    pgp_dest_t                  faildst2 = {};
    faildst2.write = stream_pipeline_dst_write;
    faildst2.param = &dstate2;
    faildst2.type = PGP_STREAM_FILE;
    faildst2.no_cache = true;
    auto pdst_fail2 = rnp::PipelineDest::create(faildst2);
    assert_non_null(pdst_fail2.get());
    dst_write(&pdst_fail2->dst(), data.data(), 10);
    assert_rnp_failure(pdst_fail2->finish());
    pdst_fail2.reset();

    /* Stopping a prefetch source before it reaches the end joins the worker. */
    std::vector<uint8_t> big(2 * 1024 * 1024, 0x33);
    for (int i = 0; i < 4; i++) {
        pgp_source_t stopsrc = {};
        assert_rnp_success(init_mem_src(&stopsrc, big.data(), big.size(), false));
        auto psrc_stop = rnp::PipelineSource::create(stopsrc);
        assert_non_null(psrc_stop.get());
        uint8_t buf[32];
        size_t  got = 0;
        assert_true(psrc_stop->src().read(buf, sizeof(buf), &got));
        assert_int_equal(got, sizeof(buf));
        psrc_stop->stop();
        psrc_stop->close();
        stopsrc.close();
    }
}

TEST_F(rnp_tests, test_multithread_stream_pipeline_file)
{
    const char *plain_path = "pipeline-plain.bin";
    const char *enc_path = "pipeline-encrypted.pgp";
    const char *dec_path = "pipeline-decrypted.bin";
    unlink(plain_path);
    unlink(enc_path);
    unlink(dec_path);

    /* Incompressible payload above the pipeline threshold. */
    std::vector<uint8_t> payload(rnp::STREAM_PIPELINE_MIN_INPUT_SIZE + 12345);
    uint32_t             x = 0x12345678;
    for (size_t i = 0; i < payload.size(); i++) {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        payload[i] = static_cast<uint8_t>(x);
    }
    stream_pipeline_write_file(plain_path, payload);

    pgp_source_t fsrc = {};
    assert_rnp_success(init_file_src(&fsrc, plain_path));
    assert_true(rnp::pipeline_source_eligible(fsrc));
    fsrc.close();

    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(rnp_ffi_set_key_provider(ffi, unused_getkeycb, NULL));
    assert_rnp_success(
      rnp_ffi_set_pass_provider(ffi, ffi_string_password_provider, (void *) "password"));

    rnp_input_t      input = NULL;
    rnp_output_t     output = NULL;
    rnp_op_encrypt_t op = NULL;

    /* Encrypt a large file: both the file source and the file destination are
     * pipelined. */
    assert_rnp_success(rnp_input_from_path(&input, plain_path));
    assert_rnp_success(rnp_output_to_path(&output, enc_path));
    assert_rnp_success(rnp_op_encrypt_create(&op, ffi, input, output));
    assert_rnp_success(rnp_op_encrypt_add_password(op, "password", "SHA256", 1024, "AES128"));
    assert_rnp_success(rnp_op_encrypt_set_compression(op, "Uncompressed", 0));
    assert_rnp_success(rnp_op_encrypt_execute(op));
    assert_rnp_success(rnp_op_encrypt_destroy(op));
    assert_rnp_success(rnp_input_destroy(input));
    assert_rnp_success(rnp_output_destroy(output));
    assert_true(static_cast<uint64_t>(file_size(enc_path)) >=
                rnp::STREAM_PIPELINE_MIN_INPUT_SIZE);

    /* Decrypt the large file into a file: pipelined on both stages. */
    assert_rnp_success(rnp_input_from_path(&input, enc_path));
    assert_rnp_success(rnp_output_to_path(&output, dec_path));
    assert_rnp_success(rnp_decrypt(ffi, input, output));
    assert_rnp_success(rnp_input_destroy(input));
    assert_rnp_success(rnp_output_destroy(output));
    auto decrypted = file_to_vec(dec_path);
    assert_int_equal(decrypted.size(), payload.size());
    assert_true(memcmp(decrypted.data(), payload.data(), payload.size()) == 0);

    /* Decrypt the same message through memory sources/destinations: the
     * single-threaded path must produce identical output. */
    auto enc = file_to_vec(enc_path);
    assert_rnp_success(rnp_input_from_memory(&input, enc.data(), enc.size(), false));
    assert_rnp_success(rnp_output_to_memory(&output, 0));
    assert_rnp_success(rnp_decrypt(ffi, input, output));
    uint8_t *decbuf = NULL;
    size_t   declen = 0;
    assert_rnp_success(rnp_output_memory_get_buf(output, &decbuf, &declen, false));
    assert_int_equal(declen, payload.size());
    assert_true(memcmp(decbuf, payload.data(), payload.size()) == 0);
    assert_rnp_success(rnp_input_destroy(input));
    assert_rnp_success(rnp_output_destroy(output));

    /* A failing user writer on the single-threaded destination stops the
     * prefetching source and reports the write failure. */
    assert_rnp_success(rnp_input_from_path(&input, enc_path));
    assert_rnp_success(
      rnp_output_to_callback(&output, stream_pipeline_fail_writer, NULL, NULL));
    assert_rnp_failure(rnp_decrypt(ffi, input, output));
    assert_rnp_success(rnp_input_destroy(input));
    assert_rnp_success(rnp_output_destroy(output));

    assert_rnp_success(rnp_ffi_destroy(ffi));
    unlink(plain_path);
    unlink(enc_path);
    unlink(dec_path);
}

static std::string
encode_raw_base64(const std::vector<uint8_t> &in)
{
    static const char tbl[] =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    out.reserve(((in.size() + 2) / 3) * 4);
    for (size_t i = 0; i < in.size(); i += 3) {
        uint32_t v = static_cast<uint32_t>(in[i]) << 16;
        if (i + 1 < in.size()) {
            v |= static_cast<uint32_t>(in[i + 1]) << 8;
        }
        if (i + 2 < in.size()) {
            v |= in[i + 2];
        }
        out.push_back(tbl[(v >> 18) & 0x3f]);
        out.push_back(tbl[(v >> 12) & 0x3f]);
        out.push_back(i + 1 < in.size() ? tbl[(v >> 6) & 0x3f] : '=');
        out.push_back(i + 2 < in.size() ? tbl[v & 0x3f] : '=');
    }
    return out;
}

TEST_F(rnp_tests, test_stream_armored_noheaders_rest_peek)
{
    std::vector<uint8_t> plain(4096);
    for (size_t i = 0; i < plain.size(); i++) {
        plain[i] = static_cast<uint8_t>((i * 37 + 13) & 0xff);
    }
    std::string b64_plain = encode_raw_base64(plain);

    pgp_source_t memsrc = {};
    pgp_source_t armsrc = {};
    assert_rnp_success(init_mem_src(&memsrc, b64_plain.data(), b64_plain.size(), false));
    assert_rnp_success(init_armored_src(&armsrc, &memsrc, true));

    std::vector<uint8_t> decoded;
    uint8_t              chunk[17];
    size_t               nread = 0;
    while (armsrc.read(chunk, sizeof(chunk), &nread) && nread > 0) {
        decoded.insert(decoded.end(), chunk, chunk + nread);
    }
    assert_false(armsrc.error());
    assert_int_equal(decoded.size(), plain.size());
    assert_true(memcmp(decoded.data(), plain.data(), plain.size()) == 0);
    armsrc.close();
    memsrc.close();

    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));

    rnp_op_generate_t gen = NULL;
    assert_rnp_success(rnp_op_generate_create(&gen, ffi, "EDDSA"));
    assert_rnp_success(rnp_op_generate_set_userid(gen, "b64rest@example.com"));
    assert_rnp_success(rnp_op_generate_execute(gen));
    rnp_key_handle_t key = NULL;
    assert_rnp_success(rnp_op_generate_get_key(gen, &key));
    rnp_op_generate_destroy(gen);

    rnp_output_t out = NULL;
    assert_rnp_success(rnp_output_to_memory(&out, 0));
    assert_rnp_success(rnp_key_export(key, out, RNP_KEY_EXPORT_PUBLIC));
    uint8_t *buf = NULL;
    size_t   len = 0;
    assert_rnp_success(rnp_output_memory_get_buf(out, &buf, &len, false));
    std::vector<uint8_t> one_key(buf, buf + len);
    assert_true(one_key.size() > 0 && one_key.size() < 1024);
    rnp_output_destroy(out);
    rnp_key_handle_destroy(key);
    rnp_ffi_destroy(ffi);

    std::vector<uint8_t> raw;
    while (raw.size() < 36000) {
        raw.insert(raw.end(), one_key.begin(), one_key.end());
    }
    std::string b64 = encode_raw_base64(raw);

    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    rnp_input_t input = NULL;
    assert_rnp_success(rnp_input_from_memory(
      &input, reinterpret_cast<const uint8_t *>(b64.data()), b64.size(), false));

    char *results = NULL;
    assert_rnp_success(
      rnp_import_keys(ffi,
                      input,
                      RNP_LOAD_SAVE_PUBLIC_KEYS | RNP_LOAD_SAVE_SINGLE | RNP_LOAD_SAVE_BASE64,
                      &results));
    rnp_buffer_destroy(results);

    char *contents = NULL;
    assert_rnp_success(rnp_guess_contents(input, &contents));
    assert_non_null(contents);
    rnp_buffer_destroy(contents);

    results = NULL;
    assert_rnp_success(
      rnp_import_keys(ffi,
                      input,
                      RNP_LOAD_SAVE_PUBLIC_KEYS | RNP_LOAD_SAVE_SINGLE | RNP_LOAD_SAVE_BASE64,
                      &results));
    rnp_buffer_destroy(results);
    rnp_input_destroy(input);
    rnp_ffi_destroy(ffi);
}

TEST_F(rnp_tests, test_sig_subpacket_embedded_copy_empty)
{
    pgp::pkt::sigsub::EmbeddedSignature empty_sub;
    pgp::pkt::sigsub::EmbeddedSignature copied(empty_sub);
    assert_null(copied.signature());
    auto cloned = empty_sub.clone();
    assert_non_null(cloned);
}

TEST_F(rnp_tests, test_mpi_empty_ops)
{
    pgp::mpi a;
    pgp::mpi b;
    assert_true(a == b);
    assert_false(a != b);

    uint8_t  nonzero = 1;
    pgp::mpi c;
    c.assign(&nonzero, 1);
    assert_false(a == c);
    assert_true(a != c);

    uint8_t buf[4] = {0xaa, 0xbb, 0xcc, 0xdd};
    a.copy(buf);
    assert_int_equal(buf[0], 0xaa);
    a.forget();
    assert_int_equal(a.size(), 0);
}
