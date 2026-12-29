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

#include <algorithm>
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
#include "pkcs11_test_module.h"
#include <nlohmann/json.hpp>

#ifndef _WIN32
#include <dlfcn.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#if defined(ENABLE_PQC)
#include "crypto/dilithium.h"
#include "crypto/dilithium_common.h"
#include "crypto/exdsa_ecdhkem.h"
#include "crypto/kyber.h"
#include "crypto/kyber_common.h"
#include "crypto/mem.h"
#include "crypto/rng.h"
#endif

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

void
encrypt_decrypt_roundtrip(rnp_ffi_t ffi, rnp_key_handle_t key, const std::string &msg)
{
    rnp_input_t input = NULL;
    assert_rnp_success(
      rnp_input_from_memory(&input, (const uint8_t *) msg.data(), msg.size(), false));
    rnp_output_t encout = NULL;
    assert_rnp_success(rnp_output_to_memory(&encout, 0));
    rnp_op_encrypt_t eop = NULL;
    assert_rnp_success(rnp_op_encrypt_create(&eop, ffi, input, encout));
    assert_rnp_success(rnp_op_encrypt_add_recipient(eop, key));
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
    assert_true(std::string(plainbuf, plainbuf + plainlen) == msg);
    rnp_output_destroy(pout);
}

#if defined(RNP_PKCS11_TEST_MODULE)
typedef int (*test_module_add_key_fn)(
  const char *, const uint8_t *, size_t, int, const uint8_t *, size_t);

class TestPkcs11Module {
  public:
    void *                 handle{nullptr};
    test_module_add_key_fn add_key{nullptr};

    TestPkcs11Module() = default;
    TestPkcs11Module(const TestPkcs11Module &) = delete;
    TestPkcs11Module &operator=(const TestPkcs11Module &) = delete;
    ~TestPkcs11Module()
    {
        close();
    }

    void
    close()
    {
        if (handle) {
            dlclose(handle);
        }
        handle = nullptr;
        add_key = nullptr;
    }

    bool
    open()
    {
        close();
        handle = dlopen(RNP_PKCS11_TEST_MODULE, RTLD_NOW | RTLD_LOCAL);
        if (!handle) {
            return false;
        }
        add_key =
          reinterpret_cast<test_module_add_key_fn>(dlsym(handle, "rnp_test_pkcs11_add_key"));
        if (!add_key) {
            close();
            return false;
        }
        return true;
    }

    bool
    add(const char *label, uint8_t id, int kind, const uint8_t *value, size_t len)
    {
        return add_key(label, &id, 1, kind, value, len) == 0;
    }
};

std::string
pkcs11_test_uri(const char *label, uint8_t id)
{
    char buf[160] = {0};
    snprintf(buf,
             sizeof(buf),
             "pkcs11:token=rnp-test-pqc;object=%s;id=%%%02x",
             label,
             static_cast<unsigned>(id));
    return std::string(buf);
}
#endif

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

    /* key bindings: classical keys use a single PKCS#11 URI */
    rnp::pkcs11::Binding binding;
    assert_false(
      rnp::pkcs11::parse_binding("pkcs11:token=only-token", PGP_PKA_ECDSA, binding));
    assert_true(rnp::pkcs11::parse_binding(
      "pkcs11:token=My%20Token;object=my-key;id=%01", PGP_PKA_ECDSA, binding));
    assert_false(binding.composite);
    assert_true(binding.classical.token == "My Token");
    assert_false(binding.classical_software);
    assert_false(binding.pq_software);
    assert_true(binding.classical_uri == "pkcs11:token=My%20Token;object=my-key;id=%01");
    /* classical bindings do not accept the two-component syntax */
    assert_false(rnp::pkcs11::parse_binding(
      "pkcs11:token=t;id=%01 pkcs11:token=t;id=%02", PGP_PKA_ECDSA, binding));
    assert_false(
      rnp::pkcs11::parse_binding("software pkcs11:token=t;id=%02", PGP_PKA_ECDSA, binding));
#if defined(ENABLE_PQC) && defined(ENABLE_CRYPTO_REFRESH)
    /* composite post-quantum keys use <classical> <post-quantum> */
    assert_false(rnp::pkcs11::parse_binding(
      "pkcs11:token=t;id=%01", PGP_PKA_DILITHIUM3_ED25519, binding));
    assert_false(
      rnp::pkcs11::parse_binding("pkcs11:token=t;id=%01 pkcs11:token=t;id=%02 software",
                                 PGP_PKA_DILITHIUM3_ED25519,
                                 binding));
    assert_false(
      rnp::pkcs11::parse_binding("software software", PGP_PKA_DILITHIUM3_ED25519, binding));
    assert_false(rnp::pkcs11::parse_binding(
      "pkcs11:token=t;id=%01 software extra", PGP_PKA_DILITHIUM3_ED25519, binding));
    assert_true(rnp::pkcs11::parse_binding(
      "pkcs11:token=t;object=classical;id=%01 pkcs11:token=t;object=pq;id=%02",
      PGP_PKA_DILITHIUM3_ED25519,
      binding));
    assert_true(binding.composite);
    assert_false(binding.classical_software);
    assert_false(binding.pq_software);
    assert_true(binding.classical.object == "classical");
    assert_true(binding.classical.id == std::vector<uint8_t>({0x01}));
    assert_true(binding.pq.object == "pq");
    assert_true(binding.pq.id == std::vector<uint8_t>({0x02}));
    assert_true(binding.classical_uri == "pkcs11:token=t;object=classical;id=%01");
    assert_true(binding.pq_uri == "pkcs11:token=t;object=pq;id=%02");
    assert_true(rnp::pkcs11::parse_binding(
      "software pkcs11:token=t;id=%02", PGP_PKA_DILITHIUM3_ED25519, binding));
    assert_true(binding.composite);
    assert_true(binding.classical_software);
    assert_false(binding.pq_software);
    assert_true(binding.classical_uri.empty());
    assert_true(binding.pq.id == std::vector<uint8_t>({0x02}));
    assert_true(rnp::pkcs11::parse_binding(
      "pkcs11:token=t;id=%01 software", PGP_PKA_DILITHIUM3_ED25519, binding));
    assert_false(binding.classical_software);
    assert_true(binding.pq_software);
    assert_true(binding.pq_uri.empty());
#endif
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

#if defined(RNP_PKCS11_TEST_MODULE)
TEST_F(rnp_tests, test_ffi_pkcs11_test_module_ecdh)
{
    TestPkcs11Module mod;
    if (!mod.open()) {
        GTEST_SKIP() << "PKCS#11 test module not found";
    }
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(rnp_ffi_set_pkcs11_module(ffi, RNP_PKCS11_TEST_MODULE));
    assert_rnp_success(
      rnp_ffi_set_pass_provider(ffi, ffi_string_password_provider, (void *) "1234"));

    /* legacy ECDH over Curve25519: the OpenPGP key stores the public value as
     * 0x40 || u and the secret scalar as a big-endian MPI; the token key object
     * holds the raw RFC 7748 little-endian scalar as a CKK_EC_MONTGOMERY key. */
    rnp_op_generate_t op = NULL;
    assert_rnp_success(rnp_op_generate_create(&op, ffi, "ECDSA"));
    assert_rnp_success(rnp_op_generate_set_curve(op, "NIST P-256"));
    assert_rnp_success(rnp_op_generate_set_userid(op, "pkcs11-mod <pkcs11-mod@rnp>"));
    assert_rnp_success(rnp_op_generate_execute(op));
    rnp_key_handle_t primary = NULL;
    assert_rnp_success(rnp_op_generate_get_key(op, &primary));
    rnp_op_generate_destroy(op);
    rnp_op_generate_t subop = NULL;
    assert_rnp_success(rnp_op_generate_subkey_create(&subop, ffi, primary, "ECDH"));
    assert_rnp_success(rnp_op_generate_set_curve(subop, "Curve25519"));
    assert_rnp_success(rnp_op_generate_execute(subop));
    rnp_op_generate_destroy(subop);
    rnp_key_handle_t ecdh = NULL;
    assert_rnp_success(rnp_key_get_subkey_at(primary, 0, &ecdh));

    auto *ecdh_mat = dynamic_cast<pgp::ECDHKeyMaterial *>(ecdh->sec->material());
    assert_non_null(ecdh_mat);
    const pgp::mpi &x = ecdh_mat->x();
    assert_int_not_equal(x.size(), 0);
    assert_true(x.size() <= 32);
    std::vector<uint8_t> scalar(32, 0);
    memcpy(scalar.data() + 32 - x.size(), x.data(), x.size());
    std::reverse(scalar.begin(), scalar.end());
    assert_true(mod.add(
      "rnp-ecdh-x25519", 0x11, RNP_TEST_PKCS11_KEY_X25519, scalar.data(), scalar.size()));
    assert_rnp_success(
      rnp_key_set_pkcs11(ecdh, pkcs11_test_uri("rnp-ecdh-x25519", 0x11).c_str()));
    bool on_pkcs11 = false;
    assert_rnp_success(rnp_key_is_on_pkcs11(ecdh, &on_pkcs11));
    assert_true(on_pkcs11);
    encrypt_decrypt_roundtrip(ffi, ecdh, "pkcs11 module ecdh curve25519 message");
    rnp_key_handle_destroy(ecdh);

#if defined(ENABLE_CRYPTO_REFRESH)
    /* v6 primary with native X25519 and X448 encryption subkeys (RFC 9580) */
    rnp_op_generate_t v6op = NULL;
    assert_rnp_success(rnp_op_generate_create(&v6op, ffi, "ECDSA"));
    assert_rnp_success(rnp_op_generate_set_curve(v6op, "NIST P-256"));
    assert_rnp_success(rnp_op_generate_set_v6_key(v6op));
    assert_rnp_success(rnp_op_generate_set_userid(v6op, "pkcs11-v6 <pkcs11-v6@rnp>"));
    assert_rnp_success(rnp_op_generate_execute(v6op));
    rnp_key_handle_t v6primary = NULL;
    assert_rnp_success(rnp_op_generate_get_key(v6op, &v6primary));
    rnp_op_generate_destroy(v6op);

    rnp_op_generate_t x25519op = NULL;
    assert_rnp_success(rnp_op_generate_subkey_create(&x25519op, ffi, v6primary, "X25519"));
    assert_rnp_success(rnp_op_generate_add_usage(x25519op, "encrypt"));
    assert_rnp_success(rnp_op_generate_execute(x25519op));
    rnp_op_generate_destroy(x25519op);
    rnp_key_handle_t x25519 = NULL;
    assert_rnp_success(rnp_key_get_subkey_at(v6primary, 0, &x25519));
    auto *x25519_mat = dynamic_cast<pgp::X25519KeyMaterial *>(x25519->sec->material());
    assert_non_null(x25519_mat);
    assert_int_equal(x25519_mat->priv().size(), 32);
    assert_true(mod.add("rnp-x25519",
                        0x21,
                        RNP_TEST_PKCS11_KEY_X25519,
                        x25519_mat->priv().data(),
                        x25519_mat->priv().size()));
    assert_rnp_success(
      rnp_key_set_pkcs11(x25519, pkcs11_test_uri("rnp-x25519", 0x21).c_str()));
    encrypt_decrypt_roundtrip(ffi, x25519, "pkcs11 module x25519 message");
    rnp_key_handle_destroy(x25519);

    rnp_op_generate_t x448op = NULL;
    assert_rnp_success(rnp_op_generate_subkey_create(&x448op, ffi, v6primary, "X448"));
    assert_rnp_success(rnp_op_generate_add_usage(x448op, "encrypt"));
    assert_rnp_success(rnp_op_generate_execute(x448op));
    rnp_op_generate_destroy(x448op);
    rnp_key_handle_t x448 = NULL;
    assert_rnp_success(rnp_key_get_subkey_at(v6primary, 1, &x448));
    auto *x448_mat = dynamic_cast<pgp::X448KeyMaterial *>(x448->sec->material());
    assert_non_null(x448_mat);
    assert_int_equal(x448_mat->priv().size(), 56);
    assert_true(mod.add("rnp-x448",
                        0x22,
                        RNP_TEST_PKCS11_KEY_X448,
                        x448_mat->priv().data(),
                        x448_mat->priv().size()));
    assert_rnp_success(rnp_key_set_pkcs11(x448, pkcs11_test_uri("rnp-x448", 0x22).c_str()));
    encrypt_decrypt_roundtrip(ffi, x448, "pkcs11 module x448 message");
    rnp_key_handle_destroy(x448);
    rnp_key_handle_destroy(v6primary);
#endif

    rnp_key_handle_destroy(primary);
    assert_rnp_success(rnp_ffi_set_pkcs11_module(ffi, NULL));
    rnp_ffi_destroy(ffi);
}

TEST_F(rnp_tests, test_ffi_pkcs11_test_module_ed448)
{
#if defined(ENABLE_CRYPTO_REFRESH)
    TestPkcs11Module mod;
    if (!mod.open()) {
        GTEST_SKIP() << "PKCS#11 test module not found";
    }
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(rnp_ffi_set_pkcs11_module(ffi, RNP_PKCS11_TEST_MODULE));
    assert_rnp_success(
      rnp_ffi_set_pass_provider(ffi, ffi_string_password_provider, (void *) "1234"));

    rnp_op_generate_t op = NULL;
    assert_rnp_success(rnp_op_generate_create(&op, ffi, "ED448"));
    assert_rnp_success(
      rnp_op_generate_set_userid(op, "pkcs11-mod-ed448 <pkcs11-mod-ed448@rnp>"));
    assert_rnp_success(rnp_op_generate_execute(op));
    rnp_key_handle_t key = NULL;
    assert_rnp_success(rnp_op_generate_get_key(op, &key));
    rnp_op_generate_destroy(op);
    auto *mat = dynamic_cast<pgp::Ed448KeyMaterial *>(key->sec->material());
    assert_non_null(mat);
    assert_int_equal(mat->priv().size(), 57);
    assert_true(mod.add(
      "rnp-ed448", 0x31, RNP_TEST_PKCS11_KEY_ED448, mat->priv().data(), mat->priv().size()));
    assert_rnp_success(rnp_key_set_pkcs11(key, pkcs11_test_uri("rnp-ed448", 0x31).c_str()));
    sign_verify_detached(ffi, key, "pkcs11 module ed448 message");

    /* a wrong PIN fails the signing operation */
    assert_rnp_success(
      rnp_ffi_set_pass_provider(ffi, ffi_string_password_provider, (void *) "9999"));
    rnp_input_t input = NULL;
    assert_rnp_success(rnp_input_from_memory(&input, (const uint8_t *) "x", 1, false));
    rnp_output_t output = NULL;
    assert_rnp_success(rnp_output_to_memory(&output, 0));
    rnp_op_sign_t sop = NULL;
    assert_rnp_success(rnp_op_sign_detached_create(&sop, ffi, input, output));
    assert_rnp_success(rnp_op_sign_add_signature(sop, key, NULL));
    assert_int_equal(rnp_op_sign_execute(sop), RNP_ERROR_BAD_PASSWORD);
    rnp_op_sign_destroy(sop);
    rnp_input_destroy(input);
    rnp_output_destroy(output);

    rnp_key_handle_destroy(key);
    assert_rnp_success(rnp_ffi_set_pkcs11_module(ffi, NULL));
    rnp_ffi_destroy(ffi);
#else
    GTEST_SKIP() << "ENABLE_CRYPTO_REFRESH is not enabled";
#endif
}
#endif

/* Opt-in live test against a hardware PKCS#11 module. Set
 *   RNP_TEST_PKCS11_MODULE  - path to the PKCS#11 module
 *   RNP_TEST_PKCS11_FPR     - fingerprint of the key to bind
 *   RNP_TEST_PKCS11_URI     - PKCS#11 URI of its key object
 *   RNP_TEST_PKCS11_PIN     - PIN (default: 123456)
 * and provide a key file (public or secret, for example from gpg --export)
 * through RNP_TEST_PKCS11_KEYFILE, ./pkcs11-live-key.pgp, or
 * src/tests/pkcs11-live-key.pgp. The test signs and/or encrypts according to
 * the key's usage flags and is skipped when the settings or files are absent. */
TEST_F(rnp_tests, test_ffi_pkcs11_live)
{
    const char *module = getenv("RNP_TEST_PKCS11_MODULE");
    if (!module || !*module) {
        GTEST_SKIP() << "RNP_TEST_PKCS11_MODULE not set";
    }
    if (!file_readable(module)) {
        GTEST_SKIP() << "PKCS#11 module not readable: " << module;
    }
    const char *fpr = getenv("RNP_TEST_PKCS11_FPR");
    const char *uri = getenv("RNP_TEST_PKCS11_URI");
    if (!fpr || !*fpr || !uri || !*uri) {
        GTEST_SKIP() << "RNP_TEST_PKCS11_FPR or RNP_TEST_PKCS11_URI not set";
    }
    const char *pin = getenv("RNP_TEST_PKCS11_PIN");
    if (!pin || !*pin) {
        pin = "123456";
    }
    std::string keyfile;
    if (const char *envfile = getenv("RNP_TEST_PKCS11_KEYFILE")) {
        keyfile = envfile;
    }
    /* The key file is test configuration supplied by the operator through the
     * environment or one of the fixed test paths; the warnings are
     * suppressed. */
    // codeql[cpp/path-injection]
    FILE *keyf = file_readable(keyfile) ? fopen(keyfile.c_str(), "rb") : nullptr;
    if (!keyf && !keyfile.empty()) {
        keyfile.clear();
    }
    if (!keyf) {
        keyfile = "pkcs11-live-key.pgp";
        // codeql[cpp/path-injection]
        keyf = fopen(keyfile.c_str(), "rb");
    }
#ifdef RNP_SOURCE_DIR
    if (!keyf) {
        keyfile = RNP_SOURCE_DIR "/src/tests/pkcs11-live-key.pgp";
        // codeql[cpp/path-injection]
        keyf = fopen(keyfile.c_str(), "rb");
    }
#endif
    if (!keyf) {
        GTEST_SKIP() << "pkcs11-live-key.pgp not found";
    }
    fclose(keyf);

    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(rnp_ffi_set_pkcs11_module(ffi, module));
    /* the default profile marks legacy RSA encryption as insecure; allow it
     * for this hardware test as the smartcard live test does */
    assert_true(allow_legacy_encryption(ffi));
    rnp_input_t input = NULL;
    // codeql[cpp/path-injection]
    assert_rnp_success(rnp_input_from_path(&input, keyfile.c_str()));
    assert_rnp_success(rnp_import_keys(
      ffi, input, RNP_LOAD_SAVE_PUBLIC_KEYS | RNP_LOAD_SAVE_SECRET_KEYS, NULL));
    rnp_input_destroy(input);

    rnp_key_handle_t key = NULL;
    assert_rnp_success(rnp_locate_key(ffi, "fingerprint", fpr, &key));
    assert_non_null(key);
    assert_rnp_success(rnp_key_set_pkcs11(key, uri));
    bool on_pkcs11 = false;
    assert_rnp_success(rnp_key_is_on_pkcs11(key, &on_pkcs11));
    assert_true(on_pkcs11);
    assert_rnp_success(
      rnp_ffi_set_pass_provider(ffi, ffi_string_password_provider, (void *) pin));

    bool can_sign = false;
    bool can_encrypt = false;
    assert_rnp_success(rnp_key_allows_usage(key, "sign", &can_sign));
    assert_rnp_success(rnp_key_allows_usage(key, "encrypt", &can_encrypt));
    if (can_sign) {
        sign_verify_detached(ffi, key, "pkcs11 live signed message");
    }
    if (can_encrypt) {
        encrypt_decrypt_roundtrip(ffi, key, "pkcs11 live encrypted message");
    }
    assert_true(can_sign || can_encrypt);

    rnp_key_handle_destroy(key);
    assert_rnp_success(rnp_ffi_set_pkcs11_module(ffi, NULL));
    rnp_ffi_destroy(ffi);
}
#endif

#if defined(ENABLE_PQC) && defined(ENABLE_CRYPTO_REFRESH) && \
  defined(RNP_TEST_PKCS11_MODULE_PATH) && !defined(_WIN32)
namespace {

struct test_p11_module {
    void *handle = nullptr;
    void (*set_ops)(const rnp_test_p11_ops *, void *) = nullptr;
    void (*set_pin)(const char *) = nullptr;
    void (*reset)(void) = nullptr;
    int (*add_object)(unsigned long,
                      unsigned long,
                      unsigned long,
                      const unsigned char *,
                      size_t,
                      const char *,
                      const unsigned char *,
                      size_t) = nullptr;

    bool
    open(const char *path)
    {
        handle = dlopen(path, RTLD_NOW | RTLD_LOCAL);
        if (!handle) {
            return false;
        }
        set_ops = reinterpret_cast<decltype(set_ops)>(dlsym(handle, "rnp_test_p11_set_ops"));
        set_pin = reinterpret_cast<decltype(set_pin)>(dlsym(handle, "rnp_test_p11_set_pin"));
        reset = reinterpret_cast<decltype(reset)>(dlsym(handle, "rnp_test_p11_reset"));
        add_object =
          reinterpret_cast<decltype(add_object)>(dlsym(handle, "rnp_test_p11_add_object"));
        return set_ops && set_pin && reset && add_object;
    }

    ~test_p11_module()
    {
        if (handle) {
            dlclose(handle);
        }
    }
};

pgp_hash_alg_t
p11_ecdsa_hash(pgp_curve_t curve)
{
    switch (curve) {
    case PGP_CURVE_NIST_P_384:
    case PGP_CURVE_BP384:
        return PGP_HASH_SHA384;
    case PGP_CURVE_NIST_P_521:
    case PGP_CURVE_BP512:
        return PGP_HASH_SHA512;
    default:
        return PGP_HASH_SHA256;
    }
}

int
test_p11_sign(void *               ctx,
              unsigned long        key_type,
              unsigned long        param_set,
              const unsigned char *key,
              size_t               key_len,
              unsigned long        mechanism,
              const unsigned char *data,
              size_t               data_len,
              unsigned char *      sig,
              size_t *             sig_len)
{
    (void) ctx;
    try {
        rnp::RNG             rng;
        std::vector<uint8_t> out;
        if (mechanism == RNP_TEST_P11_CKM_ML_DSA) {
            if (key_type != RNP_TEST_P11_CKK_ML_DSA) {
                return 1;
            }
            auto param =
              (param_set == RNP_TEST_P11_CKP_ML_DSA_65) ? dilithium_L3 : dilithium_L5;
            pgp_dilithium_private_key_t priv(key, key_len, param);
            out = priv.sign(&rng, data, data_len);
        } else if (mechanism == RNP_TEST_P11_CKM_EDDSA) {
            if (key_type != RNP_TEST_P11_CKK_EC_EDWARDS) {
                return 1;
            }
#if defined(ENABLE_CRYPTO_REFRESH)
            pgp_curve_t curve = (key_len == 57) ? PGP_CURVE_ED448 : PGP_CURVE_ED25519;
#else
            pgp_curve_t curve = PGP_CURVE_ED25519;
#endif
            std::vector<uint8_t> k(key, key + key_len);
            exdsa_private_key_t  priv(k, curve);
            if (priv.sign(&rng, out, data, data_len, PGP_HASH_SHA256)) {
                return 1;
            }
        } else if (mechanism == RNP_TEST_P11_CKM_ECDSA) {
            if (key_type != RNP_TEST_P11_CKK_EC) {
                return 1;
            }
            auto                 curve = static_cast<pgp_curve_t>(param_set);
            std::vector<uint8_t> k(key, key + key_len);
            exdsa_private_key_t  priv(k, curve);
            if (priv.sign(&rng, out, data, data_len, p11_ecdsa_hash(curve))) {
                return 1;
            }
        } else {
            return 1;
        }
        if (out.empty() || (out.size() > *sig_len)) {
            *sig_len = out.size();
            return 1;
        }
        memcpy(sig, out.data(), out.size());
        *sig_len = out.size();
        return 0;
    } catch (...) {
        return 1;
    }
}

int
test_p11_derive(void *               ctx,
                unsigned long        key_type,
                unsigned long        param_set,
                const unsigned char *key,
                size_t               key_len,
                const unsigned char *peer,
                size_t               peer_len,
                unsigned char *      secret_out,
                size_t *             secret_len)
{
    (void) ctx;
    (void) key_type;
    try {
        rnp::RNG               rng;
        auto                   curve = static_cast<pgp_curve_t>(param_set);
        std::vector<uint8_t>   k(key, key + key_len);
        std::vector<uint8_t>   peer_data(peer, peer + peer_len);
        ecdh_kem_private_key_t priv(k, curve);
        std::vector<uint8_t>   secret;
        if (priv.decapsulate(&rng, peer_data, secret)) {
            return 1;
        }
        if (secret.size() > *secret_len) {
            *secret_len = secret.size();
            return 1;
        }
        memcpy(secret_out, secret.data(), secret.size());
        *secret_len = secret.size();
        return 0;
    } catch (...) {
        return 1;
    }
}

int
test_p11_decapsulate(void *               ctx,
                     unsigned long        key_type,
                     unsigned long        param_set,
                     const unsigned char *key,
                     size_t               key_len,
                     const unsigned char *ciphertext,
                     size_t               ciphertext_len,
                     unsigned char *      secret_out,
                     size_t *             secret_len)
{
    (void) ctx;
    (void) key_type;
    try {
        rnp::RNG          rng;
        kyber_parameter_e param =
          (param_set == RNP_TEST_P11_CKP_ML_KEM_768) ? kyber_768 : kyber_1024;
        std::vector<uint8_t>    k(key, key + key_len);
        pgp_kyber_private_key_t priv(k, param);
        auto                    shared = priv.decapsulate(&rng, ciphertext, ciphertext_len);
        if (shared.size() > *secret_len) {
            *secret_len = shared.size();
            return 1;
        }
        memcpy(secret_out, shared.data(), shared.size());
        *secret_len = shared.size();
        return 0;
    } catch (...) {
        return 1;
    }
}

rnp_result_t
sign_detached_result(rnp_ffi_t ffi, rnp_key_handle_t key, const std::string &msg)
{
    rnp_input_t   input = NULL;
    rnp_output_t  output = NULL;
    rnp_op_sign_t sop = NULL;
    if (rnp_input_from_memory(&input, (const uint8_t *) msg.data(), msg.size(), false)) {
        return RNP_ERROR_GENERIC;
    }
    if (rnp_output_to_memory(&output, 0)) {
        rnp_input_destroy(input);
        return RNP_ERROR_GENERIC;
    }
    if (rnp_op_sign_detached_create(&sop, ffi, input, output)) {
        rnp_input_destroy(input);
        rnp_output_destroy(output);
        return RNP_ERROR_GENERIC;
    }
    if (rnp_op_sign_add_signature(sop, key, NULL)) {
        rnp_op_sign_destroy(sop);
        rnp_input_destroy(input);
        rnp_output_destroy(output);
        return RNP_ERROR_GENERIC;
    }
    auto ret = rnp_op_sign_execute(sop);
    rnp_op_sign_destroy(sop);
    rnp_input_destroy(input);
    rnp_output_destroy(output);
    return ret;
}

rnp_result_t
encrypt_message(rnp_ffi_t             ffi,
                rnp_key_handle_t      recipient,
                const std::string &   msg,
                std::vector<uint8_t> &out)
{
    rnp_input_t input = NULL;
    if (rnp_input_from_memory(&input, (const uint8_t *) msg.data(), msg.size(), false)) {
        return RNP_ERROR_GENERIC;
    }
    rnp_output_t output = NULL;
    if (rnp_output_to_memory(&output, 0)) {
        rnp_input_destroy(input);
        return RNP_ERROR_GENERIC;
    }
    rnp_op_encrypt_t eop = NULL;
    auto             ret = rnp_op_encrypt_create(&eop, ffi, input, output);
    if (!ret) {
        ret = rnp_op_encrypt_add_recipient(eop, recipient);
    }
    if (!ret) {
        ret = rnp_op_encrypt_execute(eop);
    }
    if (eop) {
        rnp_op_encrypt_destroy(eop);
    }
    rnp_input_destroy(input);
    if (!ret) {
        uint8_t *buf = NULL;
        size_t   len = 0;
        ret = rnp_output_memory_get_buf(output, &buf, &len, false);
        if (!ret) {
            out.assign(buf, buf + len);
        }
    }
    rnp_output_destroy(output);
    return ret;
}

rnp_result_t
decrypt_message(rnp_ffi_t ffi, const std::vector<uint8_t> &enc, std::string &plain)
{
    rnp_input_t input = NULL;
    if (rnp_input_from_memory(&input, enc.data(), enc.size(), false)) {
        return RNP_ERROR_GENERIC;
    }
    rnp_output_t output = NULL;
    if (rnp_output_to_memory(&output, 0)) {
        rnp_input_destroy(input);
        return RNP_ERROR_GENERIC;
    }
    auto ret = rnp_decrypt(ffi, input, output);
    rnp_input_destroy(input);
    if (!ret) {
        uint8_t *buf = NULL;
        size_t   len = 0;
        ret = rnp_output_memory_get_buf(output, &buf, &len, false);
        if (!ret) {
            plain.assign(buf, buf + len);
        }
    }
    rnp_output_destroy(output);
    return ret;
}

} // namespace

TEST_F(rnp_tests, test_ffi_pkcs11_pqc_composite)
{
    test_p11_module mod;
    if (!mod.open(RNP_TEST_PKCS11_MODULE_PATH)) {
        GTEST_SKIP() << "in-tree PKCS#11 test module could not be loaded";
    }
    mod.reset();
    rnp_test_p11_ops ops{};
    ops.sign = test_p11_sign;
    ops.derive = test_p11_derive;
    ops.decapsulate = test_p11_decapsulate;
    mod.set_ops(&ops, nullptr);
    mod.set_pin("1234");

    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(rnp_ffi_set_pkcs11_module(ffi, RNP_TEST_PKCS11_MODULE_PATH));
    assert_rnp_success(
      rnp_ffi_set_pass_provider(ffi, ffi_string_password_provider, (void *) "1234"));

    /* v6 ML-DSA-65+Ed25519 signing key with an ML-KEM-768+X25519 encryption subkey */
    rnp_op_generate_t op = NULL;
    assert_rnp_success(rnp_op_generate_create(&op, ffi, "ML-DSA-65+ED25519"));
    assert_rnp_success(rnp_op_generate_set_userid(op, "pkcs11-pqc <pkcs11-pqc@rnp>"));
    assert_rnp_success(rnp_op_generate_execute(op));
    rnp_key_handle_t sign_key = NULL;
    assert_rnp_success(rnp_op_generate_get_key(op, &sign_key));
    rnp_op_generate_destroy(op);
    op = NULL;

    assert_rnp_success(rnp_op_generate_subkey_create(&op, ffi, sign_key, "ML-KEM-768+X25519"));
    assert_rnp_success(rnp_op_generate_execute(op));
    rnp_op_generate_destroy(op);
    op = NULL;
    rnp_key_handle_t enc_key = NULL;
    assert_rnp_success(rnp_key_get_subkey_at(sign_key, 0, &enc_key));

    /* import the two halves of each composite key into the test module */
    auto *dmat = dynamic_cast<pgp::DilithiumEccKeyMaterial *>(sign_key->sec->material());
    assert_non_null(dmat);
    assert_true(dmat->priv().is_initialized());
    const rnp::SecureBytes sign_encoded = dmat->priv().get_encoded();
    assert_int_equal(sign_encoded.size(), 64);
    std::vector<uint8_t> ed25519_priv(sign_encoded.data(), sign_encoded.data() + 32);
    std::vector<uint8_t> mldsa_seed(sign_encoded.data() + 32,
                                    sign_encoded.data() + sign_encoded.size());

    auto *kmat = dynamic_cast<pgp::MlkemEcdhKeyMaterial *>(enc_key->sec->material());
    assert_non_null(kmat);
    assert_true(kmat->priv().is_initialized());
    const rnp::SecureBytes enc_encoded = kmat->priv().get_encoded();
    assert_int_equal(enc_encoded.size(), 96);
    std::vector<uint8_t> x25519_priv(enc_encoded.data(), enc_encoded.data() + 32);
    std::vector<uint8_t> mlkem_seed(enc_encoded.data() + 32,
                                    enc_encoded.data() + enc_encoded.size());

    const std::vector<uint8_t> id_ed{0x11};
    const std::vector<uint8_t> id_mldsa{0x12};
    const std::vector<uint8_t> id_x25519{0x21};
    const std::vector<uint8_t> id_mlkem{0x22};
    assert_int_not_equal(mod.add_object(RNP_TEST_P11_CKO_PRIVATE_KEY,
                                        RNP_TEST_P11_CKK_EC_EDWARDS,
                                        0,
                                        id_ed.data(),
                                        id_ed.size(),
                                        "ml-dsa-classical",
                                        ed25519_priv.data(),
                                        ed25519_priv.size()),
                         0);
    assert_int_not_equal(mod.add_object(RNP_TEST_P11_CKO_PRIVATE_KEY,
                                        RNP_TEST_P11_CKK_ML_DSA,
                                        RNP_TEST_P11_CKP_ML_DSA_65,
                                        id_mldsa.data(),
                                        id_mldsa.size(),
                                        "ml-dsa-65",
                                        mldsa_seed.data(),
                                        mldsa_seed.size()),
                         0);
    assert_int_not_equal(mod.add_object(RNP_TEST_P11_CKO_PRIVATE_KEY,
                                        RNP_TEST_P11_CKK_EC_MONTGOMERY,
                                        (unsigned long) PGP_CURVE_25519,
                                        id_x25519.data(),
                                        id_x25519.size(),
                                        "ml-kem-classical",
                                        x25519_priv.data(),
                                        x25519_priv.size()),
                         0);
    assert_int_not_equal(mod.add_object(RNP_TEST_P11_CKO_PRIVATE_KEY,
                                        RNP_TEST_P11_CKK_ML_KEM,
                                        RNP_TEST_P11_CKP_ML_KEM_768,
                                        id_mlkem.data(),
                                        id_mlkem.size(),
                                        "ml-kem-768",
                                        mlkem_seed.data(),
                                        mlkem_seed.size()),
                         0);

    /* composite keys require the two-component binding */
    assert_int_equal(rnp_key_set_pkcs11(sign_key, "pkcs11:token=rnp-test-pqc;id=%12"),
                     RNP_ERROR_BAD_PARAMETERS);
    assert_int_equal(rnp_key_set_pkcs11(sign_key, "software software"),
                     RNP_ERROR_BAD_PARAMETERS);
    const std::string sign_both = "pkcs11:token=rnp-test-pqc;object=ml-dsa-classical;id=%11 "
                                  "pkcs11:token=rnp-test-pqc;object=ml-dsa-65;id=%12";
    const std::string sign_classical_sw =
      "software pkcs11:token=rnp-test-pqc;object=ml-dsa-65;id=%12";
    const std::string sign_pq_sw =
      "pkcs11:token=rnp-test-pqc;object=ml-dsa-classical;id=%11 software";
    assert_rnp_success(rnp_key_set_pkcs11(sign_key, sign_both.c_str()));

    bool on_pkcs11 = false;
    assert_rnp_success(rnp_key_is_on_pkcs11(sign_key, &on_pkcs11));
    assert_true(on_pkcs11);
    char *pinfo = NULL;
    assert_rnp_success(rnp_key_get_pkcs11_info(sign_key, &pinfo));
    assert_non_null(pinfo);
    {
        auto jso = nlohmann::ordered_json::parse(pinfo);
        assert_string_equal(jso.at("protection").get<std::string>().c_str(), "PKCS#11");
        assert_string_equal(jso.at("uri").get<std::string>().c_str(), sign_both.c_str());
        assert_true(jso.at("composite").get<bool>());
        assert_false(jso.at("classical").at("software").get<bool>());
        assert_string_equal(jso.at("classical").at("object").get<std::string>().c_str(),
                            "ml-dsa-classical");
        assert_string_equal(jso.at("classical").at("id").get<std::string>().c_str(), "11");
        assert_false(jso.at("post-quantum").at("software").get<bool>());
        assert_string_equal(jso.at("post-quantum").at("object").get<std::string>().c_str(),
                            "ml-dsa-65");
        assert_string_equal(jso.at("post-quantum").at("id").get<std::string>().c_str(), "12");
    }
    rnp_buffer_destroy(pinfo);

    /* signing with both halves on the token */
    sign_verify_detached(ffi, sign_key, "pkcs11 composite mldsa message");

    /* a mechanism failure on the token half is reported as not supported */
    rnp_test_p11_ops no_sign_ops = ops;
    no_sign_ops.sign = nullptr;
    mod.set_ops(&no_sign_ops, nullptr);
    assert_rnp_success(rnp_key_set_pkcs11(sign_key, sign_classical_sw.c_str()));
    assert_int_equal(sign_detached_result(ffi, sign_key, "pkcs11 mechanism error"),
                     RNP_ERROR_NOT_SUPPORTED);
    mod.set_ops(&ops, nullptr);

    /* binding the ML-DSA component to a classical token object is rejected */
    const std::string sign_wrong_object =
      "pkcs11:token=rnp-test-pqc;object=ml-dsa-classical;id=%11 "
      "pkcs11:token=rnp-test-pqc;object=ml-dsa-classical;id=%11";
    assert_rnp_success(rnp_key_set_pkcs11(sign_key, sign_wrong_object.c_str()));
    assert_int_equal(sign_detached_result(ffi, sign_key, "pkcs11 wrong key type"),
                     RNP_ERROR_NO_SUITABLE_KEY);
    assert_rnp_success(rnp_key_set_pkcs11(sign_key, sign_both.c_str()));

    /* one half on the token and one half in software */
    assert_rnp_success(rnp_key_set_pkcs11(sign_key, sign_classical_sw.c_str()));
    assert_rnp_success(rnp_key_get_pkcs11_info(sign_key, &pinfo));
    {
        auto jso = nlohmann::ordered_json::parse(pinfo);
        assert_true(jso.at("classical").at("software").get<bool>());
        assert_true(jso.at("classical").at("uri").get<std::string>().empty());
        assert_false(jso.at("post-quantum").at("software").get<bool>());
        assert_string_equal(jso.at("post-quantum").at("object").get<std::string>().c_str(),
                            "ml-dsa-65");
    }
    rnp_buffer_destroy(pinfo);
    sign_verify_detached(ffi, sign_key, "pkcs11 composite classical software message");

    assert_rnp_success(rnp_key_set_pkcs11(sign_key, sign_pq_sw.c_str()));
    sign_verify_detached(ffi, sign_key, "pkcs11 composite pq software message");

    /* wrong PIN maps to RNP_ERROR_BAD_PASSWORD */
    assert_rnp_success(rnp_key_set_pkcs11(sign_key, sign_both.c_str()));
    assert_rnp_success(
      rnp_ffi_set_pass_provider(ffi, ffi_string_password_provider, (void *) "9999"));
    assert_int_equal(sign_detached_result(ffi, sign_key, "pkcs11 wrong pin"),
                     RNP_ERROR_BAD_PASSWORD);
    assert_rnp_success(
      rnp_ffi_set_pass_provider(ffi, ffi_string_password_provider, (void *) "1234"));

    /* composite PKESK decryption through the token */
    const std::string enc_both = "pkcs11:token=rnp-test-pqc;object=ml-kem-classical;id=%21 "
                                 "pkcs11:token=rnp-test-pqc;object=ml-kem-768;id=%22";
    assert_rnp_success(rnp_key_set_pkcs11(enc_key, enc_both.c_str()));
    assert_rnp_success(rnp_key_is_on_pkcs11(enc_key, &on_pkcs11));
    assert_true(on_pkcs11);
    const std::string    msg = "pkcs11 composite mlkem message";
    std::vector<uint8_t> enc;
    assert_rnp_success(encrypt_message(ffi, enc_key, msg, enc));
    assert_false(enc.empty());
    std::string plain;
    assert_rnp_success(decrypt_message(ffi, enc, plain));
    assert_true(plain == msg);

    /* wrong PIN maps to RNP_ERROR_BAD_PASSWORD for decryption too */
    assert_rnp_success(
      rnp_ffi_set_pass_provider(ffi, ffi_string_password_provider, (void *) "9999"));
    plain.clear();
    assert_int_equal(decrypt_message(ffi, enc, plain), RNP_ERROR_BAD_PASSWORD);
    assert_rnp_success(
      rnp_ffi_set_pass_provider(ffi, ffi_string_password_provider, (void *) "1234"));

    /* one half on the token and one half in software for decryption */
    assert_rnp_success(rnp_key_set_pkcs11(
      enc_key, "software pkcs11:token=rnp-test-pqc;object=ml-kem-768;id=%22"));
    plain.clear();
    assert_rnp_success(decrypt_message(ffi, enc, plain));
    assert_true(plain == msg);

    assert_rnp_success(rnp_key_set_pkcs11(
      enc_key, "pkcs11:token=rnp-test-pqc;object=ml-kem-classical;id=%21 software"));
    plain.clear();
    assert_rnp_success(decrypt_message(ffi, enc, plain));
    assert_true(plain == msg);

    /* binding the ML-KEM component to a classical object fails cleanly */
    assert_rnp_success(
      rnp_key_set_pkcs11(enc_key,
                         "pkcs11:token=rnp-test-pqc;object=ml-kem-classical;id=%21 "
                         "pkcs11:token=rnp-test-pqc;object=ml-kem-classical;id=%21"));
    plain.clear();
    assert_int_not_equal(decrypt_message(ffi, enc, plain), RNP_SUCCESS);

    rnp_key_handle_destroy(enc_key);
    rnp_key_handle_destroy(sign_key);
    rnp_ffi_destroy(ffi);
    mod.reset();
}

TEST_F(rnp_tests, test_ffi_pkcs11_pqc_composite_ed448_x448)
{
    test_p11_module mod;
    if (!mod.open(RNP_TEST_PKCS11_MODULE_PATH)) {
        GTEST_SKIP() << "in-tree PKCS#11 test module could not be loaded";
    }
    mod.reset();
    rnp_test_p11_ops ops{};
    ops.sign = test_p11_sign;
    ops.derive = test_p11_derive;
    ops.decapsulate = test_p11_decapsulate;
    mod.set_ops(&ops, nullptr);
    mod.set_pin("1234");

    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(rnp_ffi_set_pkcs11_module(ffi, RNP_TEST_PKCS11_MODULE_PATH));
    assert_rnp_success(
      rnp_ffi_set_pass_provider(ffi, ffi_string_password_provider, (void *) "1234"));

    rnp_op_generate_t op = NULL;
    assert_rnp_success(rnp_op_generate_create(&op, ffi, "ML-DSA-87+ED448"));
    assert_rnp_success(rnp_op_generate_set_userid(op, "pkcs11-pqc-448 <p448@rnp>"));
    assert_rnp_success(rnp_op_generate_execute(op));
    rnp_key_handle_t sign_key = NULL;
    assert_rnp_success(rnp_op_generate_get_key(op, &sign_key));
    rnp_op_generate_destroy(op);
    op = NULL;
    assert_rnp_success(rnp_op_generate_subkey_create(&op, ffi, sign_key, "ML-KEM-1024+X448"));
    assert_rnp_success(rnp_op_generate_execute(op));
    rnp_op_generate_destroy(op);
    op = NULL;
    rnp_key_handle_t enc_key = NULL;
    assert_rnp_success(rnp_key_get_subkey_at(sign_key, 0, &enc_key));

    auto *dmat = dynamic_cast<pgp::DilithiumEccKeyMaterial *>(sign_key->sec->material());
    assert_non_null(dmat);
    const rnp::SecureBytes sign_encoded = dmat->priv().get_encoded();
    assert_int_equal(sign_encoded.size(), 89);
    std::vector<uint8_t> ed448_priv(sign_encoded.data(), sign_encoded.data() + 57);
    std::vector<uint8_t> mldsa_seed(sign_encoded.data() + 57,
                                    sign_encoded.data() + sign_encoded.size());

    auto *kmat = dynamic_cast<pgp::MlkemEcdhKeyMaterial *>(enc_key->sec->material());
    assert_non_null(kmat);
    const rnp::SecureBytes enc_encoded = kmat->priv().get_encoded();
    assert_int_equal(enc_encoded.size(), 120);
    std::vector<uint8_t> x448_priv(enc_encoded.data(), enc_encoded.data() + 56);
    std::vector<uint8_t> mlkem_seed(enc_encoded.data() + 56,
                                    enc_encoded.data() + enc_encoded.size());

    const std::vector<uint8_t> id_ed{0x13};
    const std::vector<uint8_t> id_mldsa{0x14};
    const std::vector<uint8_t> id_x448{0x23};
    const std::vector<uint8_t> id_mlkem{0x24};
    assert_int_not_equal(mod.add_object(RNP_TEST_P11_CKO_PRIVATE_KEY,
                                        RNP_TEST_P11_CKK_EC_EDWARDS,
                                        0,
                                        id_ed.data(),
                                        id_ed.size(),
                                        "ml-dsa-ed448-classical",
                                        ed448_priv.data(),
                                        ed448_priv.size()),
                         0);
    assert_int_not_equal(mod.add_object(RNP_TEST_P11_CKO_PRIVATE_KEY,
                                        RNP_TEST_P11_CKK_ML_DSA,
                                        RNP_TEST_P11_CKP_ML_DSA_87,
                                        id_mldsa.data(),
                                        id_mldsa.size(),
                                        "ml-dsa-87",
                                        mldsa_seed.data(),
                                        mldsa_seed.size()),
                         0);
    assert_int_not_equal(mod.add_object(RNP_TEST_P11_CKO_PRIVATE_KEY,
                                        RNP_TEST_P11_CKK_EC_MONTGOMERY,
                                        (unsigned long) PGP_CURVE_448,
                                        id_x448.data(),
                                        id_x448.size(),
                                        "ml-kem-448-classical",
                                        x448_priv.data(),
                                        x448_priv.size()),
                         0);
    assert_int_not_equal(mod.add_object(RNP_TEST_P11_CKO_PRIVATE_KEY,
                                        RNP_TEST_P11_CKK_ML_KEM,
                                        RNP_TEST_P11_CKP_ML_KEM_1024,
                                        id_mlkem.data(),
                                        id_mlkem.size(),
                                        "ml-kem-1024",
                                        mlkem_seed.data(),
                                        mlkem_seed.size()),
                         0);

    assert_rnp_success(
      rnp_key_set_pkcs11(sign_key,
                         "pkcs11:token=rnp-test-pqc;object=ml-dsa-ed448-classical;id=%13 "
                         "pkcs11:token=rnp-test-pqc;object=ml-dsa-87;id=%14"));
    sign_verify_detached(ffi, sign_key, "pkcs11 composite mldsa ed448 message");

    assert_rnp_success(
      rnp_key_set_pkcs11(enc_key,
                         "pkcs11:token=rnp-test-pqc;object=ml-kem-448-classical;id=%23 "
                         "pkcs11:token=rnp-test-pqc;object=ml-kem-1024;id=%24"));
    const std::string    msg = "pkcs11 composite mlkem x448 message";
    std::vector<uint8_t> enc;
    assert_rnp_success(encrypt_message(ffi, enc_key, msg, enc));
    std::string plain;
    assert_rnp_success(decrypt_message(ffi, enc, plain));
    assert_true(plain == msg);

    rnp_key_handle_destroy(enc_key);
    rnp_key_handle_destroy(sign_key);
    rnp_ffi_destroy(ffi);
    mod.reset();
}
#endif
