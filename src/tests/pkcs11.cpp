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
 *     this list of conditions and the following disclaimer in the
 *     documentation and/or other materials provided with the distribution.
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

#include <cerrno>
#include <climits>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>
#include <rnp/rnp.h>
#include "rnp_tests.h"
#include "support.h"
#include "ffi-priv-types.h"
#include "key.hpp"
#include "key_material.hpp"
#include "pkcs11.hpp"
#include <nlohmann/json.hpp>

#ifndef _WIN32
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace {

bool
file_executable(const std::string &path)
{
    return !path.empty() && (access(path.c_str(), X_OK) == 0);
}

bool
file_readable(const std::string &path)
{
    return !path.empty() && (access(path.c_str(), R_OK) == 0);
}

bool
find_soft_hsm(std::string &module, std::string &util)
{
    static const char *modules[] = {
      "/opt/homebrew/lib/softhsm/libsofthsm2.so",
      "/opt/homebrew/opt/softhsm/lib/softhsm/libsofthsm2.so",
      "/usr/lib/softhsm/libsofthsm2.so",
      "/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so",
      "/usr/lib/aarch64-linux-gnu/softhsm/libsofthsm2.so",
      "/usr/lib64/pkcs11/libsofthsm2.so",
    };
    for (const char *candidate : modules) {
        if (file_readable(candidate)) {
            module = candidate;
            break;
        }
    }
    static const char *utils[] = {
      "/opt/homebrew/bin/softhsm2-util",
      "/usr/local/bin/softhsm2-util",
      "/usr/bin/softhsm2-util",
    };
    for (const char *candidate : utils) {
        if (file_executable(candidate)) {
            util = candidate;
            break;
        }
    }
    return !module.empty() && !util.empty();
}

void
der_len(std::vector<uint8_t> &out, size_t len)
{
    if (len < 0x80) {
        out.push_back(static_cast<uint8_t>(len));
    } else if (len < 0x100) {
        out.push_back(0x81);
        out.push_back(static_cast<uint8_t>(len));
    } else {
        out.push_back(0x82);
        out.push_back(static_cast<uint8_t>(len >> 8));
        out.push_back(static_cast<uint8_t>(len & 0xff));
    }
}

void
der_tlv(std::vector<uint8_t> &out, uint8_t tag, const std::vector<uint8_t> &value)
{
    out.push_back(tag);
    der_len(out, value.size());
    out.insert(out.end(), value.begin(), value.end());
}

/* Build a PKCS#8 PrivateKeyInfo for a P-256 EC key from the raw scalar and
 * uncompressed public point (0x04 || X || Y). */
std::vector<uint8_t>
p256_pkcs8(const std::vector<uint8_t> &scalar, const std::vector<uint8_t> &point)
{
    static const uint8_t oid_ec_pub[] = {0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01};
    static const uint8_t oid_p256[] = {
      0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07};
    std::vector<uint8_t> ec;
    ec.push_back(0x02);
    ec.push_back(0x01);
    ec.push_back(0x01);
    der_tlv(ec, 0x04, scalar);
    der_tlv(ec, 0xA0, std::vector<uint8_t>(oid_p256, oid_p256 + sizeof(oid_p256)));
    std::vector<uint8_t> bits;
    bits.push_back(0x00); /* unused bits */
    bits.insert(bits.end(), point.begin(), point.end());
    std::vector<uint8_t> bitstring;
    der_tlv(bitstring, 0x03, bits);
    der_tlv(ec, 0xA1, bitstring);
    std::vector<uint8_t> ecseq;
    der_tlv(ecseq, 0x30, ec);

    std::vector<uint8_t> algid;
    algid.insert(algid.end(), oid_ec_pub, oid_ec_pub + sizeof(oid_ec_pub));
    algid.insert(algid.end(), oid_p256, oid_p256 + sizeof(oid_p256));
    std::vector<uint8_t> algseq;
    der_tlv(algseq, 0x30, algid);

    std::vector<uint8_t> p8;
    p8.push_back(0x02);
    p8.push_back(0x01);
    p8.push_back(0x00);
    p8.insert(p8.end(), algseq.begin(), algseq.end());
    der_tlv(p8, 0x04, ecseq);
    std::vector<uint8_t> out;
    der_tlv(out, 0x30, p8);
    return out;
}

/* Build a PKCS#8 PrivateKeyInfo for an Ed25519 key from the 32-byte seed. */
std::vector<uint8_t>
ed25519_pkcs8(const std::vector<uint8_t> &seed)
{
    static const uint8_t oid_ed25519[] = {0x06, 0x03, 0x2B, 0x65, 0x70};
    std::vector<uint8_t> algid;
    der_tlv(algid, 0x30, std::vector<uint8_t>(oid_ed25519, oid_ed25519 + sizeof(oid_ed25519)));
    std::vector<uint8_t> key;
    der_tlv(key, 0x04, seed);
    std::vector<uint8_t> priv;
    der_tlv(priv, 0x04, key);
    std::vector<uint8_t> p8;
    p8.push_back(0x02);
    p8.push_back(0x01);
    p8.push_back(0x00);
    p8.insert(p8.end(), algid.begin(), algid.end());
    p8.insert(p8.end(), priv.begin(), priv.end());
    std::vector<uint8_t> out;
    der_tlv(out, 0x30, p8);
    return out;
}

#if defined(ENABLE_CRYPTO_REFRESH)
/* Build a PKCS#8 PrivateKeyInfo for an Ed448 key from the 57-byte seed. */
std::vector<uint8_t>
ed448_pkcs8(const std::vector<uint8_t> &seed)
{
    static const uint8_t oid_ed448[] = {0x06, 0x03, 0x2B, 0x65, 0x71};
    std::vector<uint8_t> algid;
    der_tlv(algid, 0x30, std::vector<uint8_t>(oid_ed448, oid_ed448 + sizeof(oid_ed448)));
    std::vector<uint8_t> key;
    der_tlv(key, 0x04, seed);
    std::vector<uint8_t> priv;
    der_tlv(priv, 0x04, key);
    std::vector<uint8_t> p8;
    p8.push_back(0x02);
    p8.push_back(0x01);
    p8.push_back(0x00);
    p8.insert(p8.end(), algid.begin(), algid.end());
    p8.insert(p8.end(), priv.begin(), priv.end());
    std::vector<uint8_t> out;
    der_tlv(out, 0x30, p8);
    return out;
}
#endif

FILE *
create_file_0600(const std::string &path)
{
    int fd = open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) {
        return nullptr;
    }
    FILE *f = fdopen(fd, "wb");
    if (!f) {
        close(fd);
    }
    return f;
}

bool
write_file(const std::string &path, const std::vector<uint8_t> &data)
{
    FILE *f = create_file_0600(path);
    if (!f) {
        return false;
    }
    bool ok = fwrite(data.data(), 1, data.size(), f) == data.size();
    fclose(f);
    return ok;
}

std::string
pem_wrap_private_key(const std::vector<uint8_t> &der)
{
    static const char tbl[] =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string b64;
    for (size_t i = 0; i < der.size(); i += 3) {
        uint32_t v = static_cast<uint32_t>(der[i]) << 16;
        if (i + 1 < der.size()) {
            v |= static_cast<uint32_t>(der[i + 1]) << 8;
        }
        if (i + 2 < der.size()) {
            v |= der[i + 2];
        }
        b64.push_back(tbl[(v >> 18) & 63]);
        b64.push_back(tbl[(v >> 12) & 63]);
        b64.push_back((i + 1 < der.size()) ? tbl[(v >> 6) & 63] : '=');
        b64.push_back((i + 2 < der.size()) ? tbl[v & 63] : '=');
    }
    std::string out = "-----BEGIN PRIVATE KEY-----\n";
    for (size_t i = 0; i < b64.size(); i += 64) {
        out += b64.substr(i, 64);
        out.push_back('\n');
    }
    out += "-----END PRIVATE KEY-----\n";
    return out;
}

void
sign_verify_detached(rnp_ffi_t ffi, rnp_key_handle_t key, const std::string &msg)
{
    rnp_input_t input = NULL;
    assert_rnp_success(
      rnp_input_from_memory(&input, (const uint8_t *) msg.data(), msg.size(), false));
    rnp_output_t output = NULL;
    assert_rnp_success(rnp_output_to_memory(&output, 0));
    rnp_op_sign_t sop = NULL;
    assert_rnp_success(rnp_op_sign_detached_create(&sop, ffi, input, output));
    assert_rnp_success(rnp_op_sign_add_signature(sop, key, NULL));
    assert_rnp_success(rnp_op_sign_execute(sop));
    rnp_op_sign_destroy(sop);
    rnp_input_destroy(input);
    uint8_t *sigbuf = NULL;
    size_t   siglen = 0;
    assert_rnp_success(rnp_output_memory_get_buf(output, &sigbuf, &siglen, false));
    std::vector<uint8_t> sig(sigbuf, sigbuf + siglen);
    rnp_output_destroy(output);
    assert_false(sig.empty());

    assert_rnp_success(
      rnp_input_from_memory(&input, (const uint8_t *) msg.data(), msg.size(), false));
    rnp_input_t sigin = NULL;
    assert_rnp_success(rnp_input_from_memory(&sigin, sig.data(), sig.size(), false));
    rnp_op_verify_t vop = NULL;
    assert_rnp_success(rnp_op_verify_detached_create(&vop, ffi, input, sigin));
    assert_rnp_success(rnp_op_verify_execute(vop));
    rnp_op_verify_signature_t vsig = NULL;
    assert_rnp_success(rnp_op_verify_get_signature_at(vop, 0, &vsig));
    assert_rnp_success(rnp_op_verify_signature_get_status(vsig));
    rnp_op_verify_destroy(vop);
    rnp_input_destroy(sigin);
    rnp_input_destroy(input);
}

} // namespace
#endif

TEST_F(rnp_tests, test_pkcs11_uri_parse)
{
    rnp::pkcs11::Uri uri;
    assert_false(rnp::pkcs11::parse_uri("", uri));
    assert_false(rnp::pkcs11::parse_uri("http://example", uri));
    assert_false(rnp::pkcs11::parse_uri("pkcs11:token=only-token", uri));
    assert_false(rnp::pkcs11::parse_uri("pkcs11:object=bad%ZZ", uri));
    assert_true(rnp::pkcs11::parse_uri(
      "pkcs11:token=My%20Token;object=my-key;id=%01%02%ab;type=private", uri));
    assert_true(uri.token == "My Token");
    assert_true(uri.object == "my-key");
    assert_true(uri.has_object);
    assert_true(uri.has_id);
    assert_true(uri.id == std::vector<uint8_t>({0x01, 0x02, 0xab}));
    /* id-only URI; query and fragment are ignored */
    assert_true(rnp::pkcs11::parse_uri("pkcs11:id=abc?pin-value=1234#frag", uri));
    assert_true(uri.id == std::vector<uint8_t>({'a', 'b', 'c'}));
    assert_false(uri.has_object);
    assert_true(uri.token.empty());
}

#ifndef _WIN32
TEST_F(rnp_tests, test_ffi_pkcs11_sign_soft_hsm)
{
    std::string module;
    std::string util;
    if (!find_soft_hsm(module, util)) {
        GTEST_SKIP() << "SoftHSM2 module or softhsm2-util not found";
    }
    char cwd[PATH_MAX] = {0};
    if (!getcwd(cwd, sizeof(cwd))) {
        GTEST_SKIP() << "cannot determine working directory";
    }
    const std::string dir = std::string(cwd) + "/pkcs11-test";
    const std::string tokendir = dir + "/tokens";
    const std::string conf = dir + "/softhsm2.conf";
    const std::string keyfile = dir + "/ec-p256-key.pem";
    if (mkdir(dir.c_str(), 0700) && (errno != EEXIST)) {
        GTEST_SKIP() << "cannot create " << dir;
    }
    if (mkdir(tokendir.c_str(), 0700) && (errno != EEXIST)) {
        GTEST_SKIP() << "cannot create " << tokendir;
    }
    FILE *f = create_file_0600(conf);
    if (!f) {
        GTEST_SKIP() << "cannot create " << conf;
    }
    fprintf(f, "directories.tokendir = %s\n", tokendir.c_str());
    fprintf(f, "objectstore.backend = file\n");
    fprintf(f, "log.level = ERROR\n");
    fclose(f);
    setenv("SOFTHSM2_CONF", conf.c_str(), 1);

    std::string cmd = util + " --init-token --free --label rnp-test --pin 1234 --so-pin 1234";
    if (system(cmd.c_str()) != 0) {
        GTEST_SKIP() << "softhsm2-util --init-token failed";
    }

    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    rnp_op_generate_t op = NULL;
    assert_rnp_success(rnp_op_generate_create(&op, ffi, "ECDSA"));
    assert_rnp_success(rnp_op_generate_set_curve(op, "NIST P-256"));
    assert_rnp_success(rnp_op_generate_set_userid(op, "pkcs11-test <pkcs11@rnp>"));
    assert_rnp_success(rnp_op_generate_execute(op));
    rnp_key_handle_t key = NULL;
    assert_rnp_success(rnp_op_generate_get_key(op, &key));
    rnp_op_generate_destroy(op);

    /* export the same key into SoftHSM from the generated secret material */
    auto *mat = dynamic_cast<pgp::ECDSAKeyMaterial *>(key->sec->material());
    assert_non_null(mat);
    const pgp::mpi &x = mat->x();
    const pgp::mpi &p = mat->p();
    assert_int_not_equal(x.size(), 0);
    assert_true(x.size() <= 32);
    assert_true(p.size() == 65);
    assert_int_equal(p[0], 0x04);
    std::vector<uint8_t> scalar(32, 0);
    memcpy(scalar.data() + 32 - x.size(), x.data(), x.size());
    std::vector<uint8_t> point(p.data(), p.data() + p.size());
    const std::string    pem = pem_wrap_private_key(p256_pkcs8(scalar, point));
    assert_true(write_file(keyfile, std::vector<uint8_t>(pem.begin(), pem.end())));

    cmd =
      util + " --import " + keyfile + " --token rnp-test --label rnp-ec --id 01 --pin 1234";
    assert_int_equal(system(cmd.c_str()), 0);

    /* configure the module and bind the key to the token object */
    assert_rnp_success(rnp_ffi_set_pkcs11_module(ffi, module.c_str()));
    assert_int_equal(rnp_key_set_pkcs11(key, "pkcs11:token=rnp-test"),
                     RNP_ERROR_BAD_PARAMETERS);
    assert_rnp_success(rnp_key_set_pkcs11(key, "pkcs11:token=rnp-test;object=rnp-ec;id=%01"));
    assert_rnp_success(
      rnp_ffi_set_pass_provider(ffi, ffi_string_password_provider, (void *) "1234"));

    bool on_pkcs11 = false;
    assert_rnp_success(rnp_key_is_on_pkcs11(key, &on_pkcs11));
    assert_true(on_pkcs11);
    assert_int_equal(rnp_key_is_on_pkcs11(NULL, &on_pkcs11), RNP_ERROR_NULL_POINTER);
    char *pinfo = NULL;
    assert_rnp_success(rnp_key_get_pkcs11_info(key, &pinfo));
    assert_non_null(pinfo);
    {
        auto jso = nlohmann::ordered_json::parse(pinfo);
        assert_string_equal(jso.at("protection").get<std::string>().c_str(), "PKCS#11");
        assert_string_equal(jso.at("uri").get<std::string>().c_str(),
                            "pkcs11:token=rnp-test;object=rnp-ec;id=%01");
        assert_string_equal(jso.at("token").get<std::string>().c_str(), "rnp-test");
        assert_string_equal(jso.at("object").get<std::string>().c_str(), "rnp-ec");
        assert_string_equal(jso.at("id").get<std::string>().c_str(), "01");
    }
    rnp_buffer_destroy(pinfo);
    assert_int_equal(rnp_key_get_pkcs11_info(key, NULL), RNP_ERROR_NULL_POINTER);

    /* detached signature is computed on the token and verifies with rnp */
    const std::string msg = "pkcs11 signed message";
    rnp_input_t       input = NULL;
    rnp_output_t      output = NULL;
    sign_verify_detached(ffi, key, msg);

    /* ECDH subkey decryption through the token */
    rnp_op_generate_t subop = NULL;
    assert_rnp_success(rnp_op_generate_subkey_create(&subop, ffi, key, "ECDH"));
    assert_rnp_success(rnp_op_generate_set_curve(subop, "NIST P-256"));
    assert_rnp_success(rnp_op_generate_execute(subop));
    rnp_op_generate_destroy(subop);
    rnp_key_handle_t ecdh_key = NULL;
    assert_rnp_success(rnp_key_get_subkey_at(key, 0, &ecdh_key));
    assert_rnp_success(rnp_key_is_on_pkcs11(ecdh_key, &on_pkcs11));
    assert_false(on_pkcs11);
    char *pinfo_none = NULL;
    assert_int_equal(rnp_key_get_pkcs11_info(ecdh_key, &pinfo_none),
                     RNP_ERROR_NO_SUITABLE_KEY);

    auto *ecdh_mat = dynamic_cast<pgp::ECDHKeyMaterial *>(ecdh_key->sec->material());
    assert_non_null(ecdh_mat);
    const pgp::mpi &ecdh_x = ecdh_mat->x();
    const pgp::mpi &ecdh_p = ecdh_mat->p();
    assert_int_not_equal(ecdh_x.size(), 0);
    assert_true(ecdh_x.size() <= 32);
    assert_true(ecdh_p.size() == 65);
    assert_int_equal(ecdh_p[0], 0x04);
    std::vector<uint8_t> ecdh_scalar(32, 0);
    memcpy(ecdh_scalar.data() + 32 - ecdh_x.size(), ecdh_x.data(), ecdh_x.size());
    std::vector<uint8_t> ecdh_point(ecdh_p.data(), ecdh_p.data() + ecdh_p.size());
    const std::string    ecdh_pem = pem_wrap_private_key(p256_pkcs8(ecdh_scalar, ecdh_point));
    const std::string    ecdh_file = dir + "/ecdh-p256-key.pem";
    assert_true(write_file(ecdh_file, std::vector<uint8_t>(ecdh_pem.begin(), ecdh_pem.end())));
    cmd = util + " --import " + ecdh_file +
          " --token rnp-test --label rnp-ecdh --id 02 --pin 1234";
    assert_int_equal(system(cmd.c_str()), 0);
    assert_rnp_success(
      rnp_key_set_pkcs11(ecdh_key, "pkcs11:token=rnp-test;object=rnp-ecdh;id=%02"));

    /* encrypt to the ECDH key and decrypt on the token */
    const std::string emsg = "pkcs11 ecdh message";
    assert_rnp_success(
      rnp_input_from_memory(&input, (const uint8_t *) emsg.data(), emsg.size(), false));
    rnp_output_t encout = NULL;
    assert_rnp_success(rnp_output_to_memory(&encout, 0));
    rnp_op_encrypt_t eop = NULL;
    assert_rnp_success(rnp_op_encrypt_create(&eop, ffi, input, encout));
    assert_rnp_success(rnp_op_encrypt_add_recipient(eop, ecdh_key));
    assert_rnp_success(rnp_op_encrypt_execute(eop));
    rnp_op_encrypt_destroy(eop);
    rnp_input_destroy(input);
    uint8_t *encbuf = NULL;
    size_t   enclen = 0;
    assert_rnp_success(rnp_output_memory_get_buf(encout, &encbuf, &enclen, false));
    std::vector<uint8_t> enc(encbuf, encbuf + enclen);
    rnp_output_destroy(encout);
    assert_false(enc.empty());

    rnp_input_t encin = NULL;
    assert_rnp_success(rnp_input_from_memory(&encin, enc.data(), enc.size(), false));
    rnp_output_t pout = NULL;
    assert_rnp_success(rnp_output_to_memory(&pout, 0));
    assert_rnp_success(rnp_decrypt(ffi, encin, pout));
    rnp_input_destroy(encin);
    uint8_t *plainbuf = NULL;
    size_t   plainlen = 0;
    assert_rnp_success(rnp_output_memory_get_buf(pout, &plainbuf, &plainlen, false));
    assert_true(std::string(plainbuf, plainbuf + plainlen) == emsg);
    rnp_output_destroy(pout);
    rnp_key_handle_destroy(ecdh_key);

    /* EdDSA signing through CKM_EDDSA */
    rnp_op_generate_t edop = NULL;
    assert_rnp_success(rnp_op_generate_create(&edop, ffi, "EDDSA"));
    assert_rnp_success(rnp_op_generate_set_userid(edop, "pkcs11-eddsa <pkcs11-ed@rnp>"));
    assert_rnp_success(rnp_op_generate_execute(edop));
    rnp_key_handle_t edkey = NULL;
    assert_rnp_success(rnp_op_generate_get_key(edop, &edkey));
    rnp_op_generate_destroy(edop);
    auto *edmat = dynamic_cast<pgp::EDDSAKeyMaterial *>(edkey->sec->material());
    assert_non_null(edmat);
    const pgp::mpi &ed_x = edmat->x();
    assert_int_not_equal(ed_x.size(), 0);
    assert_true(ed_x.size() <= 32);
    std::vector<uint8_t> seed(32, 0);
    memcpy(seed.data() + 32 - ed_x.size(), ed_x.data(), ed_x.size());
    const std::string ed_pem = pem_wrap_private_key(ed25519_pkcs8(seed));
    const std::string ed_file = dir + "/ed25519-key.pem";
    assert_true(write_file(ed_file, std::vector<uint8_t>(ed_pem.begin(), ed_pem.end())));
    cmd =
      util + " --import " + ed_file + " --token rnp-test --label rnp-ed --id 03 --pin 1234";
    assert_int_equal(system(cmd.c_str()), 0);
    assert_rnp_success(
      rnp_key_set_pkcs11(edkey, "pkcs11:token=rnp-test;object=rnp-ed;id=%03"));
    sign_verify_detached(ffi, edkey, "pkcs11 eddsa message");
    rnp_key_handle_destroy(edkey);

#if defined(ENABLE_CRYPTO_REFRESH)
    /* Ed448 signing through CKM_EDDSA */
    rnp_op_generate_t ed448op = NULL;
    assert_rnp_success(rnp_op_generate_create(&ed448op, ffi, "ED448"));
    assert_rnp_success(rnp_op_generate_set_userid(ed448op, "pkcs11-ed448 <pkcs11-ed448@rnp>"));
    assert_rnp_success(rnp_op_generate_execute(ed448op));
    rnp_key_handle_t ed448key = NULL;
    assert_rnp_success(rnp_op_generate_get_key(ed448op, &ed448key));
    rnp_op_generate_destroy(ed448op);
    auto *ed448mat = dynamic_cast<pgp::Ed448KeyMaterial *>(ed448key->sec->material());
    assert_non_null(ed448mat);
    const std::vector<uint8_t> &seed448 = ed448mat->priv();
    assert_int_equal(seed448.size(), 57);
    const std::string ed448_pem = pem_wrap_private_key(ed448_pkcs8(seed448));
    const std::string ed448_file = dir + "/ed448-key.pem";
    assert_true(
      write_file(ed448_file, std::vector<uint8_t>(ed448_pem.begin(), ed448_pem.end())));
    cmd = util + " --import " + ed448_file +
          " --token rnp-test --label rnp-ed448 --id 04 --pin 1234";
    assert_int_equal(system(cmd.c_str()), 0);
    assert_rnp_success(
      rnp_key_set_pkcs11(ed448key, "pkcs11:token=rnp-test;object=rnp-ed448;id=%04"));
    sign_verify_detached(ffi, ed448key, "pkcs11 ed448 message");
    rnp_key_handle_destroy(ed448key);
#endif

    /* a wrong PIN fails the signing operation */
    assert_rnp_success(
      rnp_ffi_set_pass_provider(ffi, ffi_string_password_provider, (void *) "9999"));
    assert_rnp_success(
      rnp_input_from_memory(&input, (const uint8_t *) msg.data(), msg.size(), false));
    assert_rnp_success(rnp_output_to_memory(&output, 0));
    rnp_op_sign_t sop = NULL;
    assert_rnp_success(rnp_op_sign_detached_create(&sop, ffi, input, output));
    assert_rnp_success(rnp_op_sign_add_signature(sop, key, NULL));
    assert_int_equal(rnp_op_sign_execute(sop), RNP_ERROR_BAD_PASSWORD);
    rnp_op_sign_destroy(sop);
    rnp_input_destroy(input);
    rnp_output_destroy(output);

    rnp_key_handle_destroy(key);
    rnp_ffi_destroy(ffi);
}
#endif
