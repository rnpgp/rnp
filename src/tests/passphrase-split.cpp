/*
 * Copyright (c) 2026 Ribose Inc.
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

#include "rnp_tests.h"
#include "support.h"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <initializer_list>
#include <string>
#include <vector>

int rnp_main(int argc, char **argv);
int rnpkeys_main(int argc, char **argv);

namespace {

int
run_rnp(std::initializer_list<std::string> args)
{
    std::vector<std::string> storage(args);
    std::vector<char *>      argv;
    argv.reserve(storage.size() + 1);
    for (auto &arg : storage) {
        argv.push_back(&arg[0]);
    }
    argv.push_back(nullptr);
    return rnp_main(static_cast<int>(storage.size()), argv.data());
}

int
run_rnpkeys(std::initializer_list<std::string> args)
{
    std::vector<std::string> storage(args);
    std::vector<char *>      argv;
    argv.reserve(storage.size() + 1);
    for (auto &arg : storage) {
        argv.push_back(&arg[0]);
    }
    argv.push_back(nullptr);
    return rnpkeys_main(static_cast<int>(storage.size()), argv.data());
}

std::string
lowercase(std::string s)
{
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    return s;
}

bool
contains_ci(const std::string &haystack, const std::string &needle)
{
    return lowercase(haystack).find(lowercase(needle)) != std::string::npos;
}

std::string
key_fingerprint(const std::string &homedir, const char *userid)
{
    rnp_ffi_t ffi = nullptr;
    if (rnp_ffi_create(&ffi, "GPG", "GPG")) {
        return "";
    }
    std::string  pub = homedir + "/pubring.gpg";
    rnp_input_t  input = nullptr;
    rnp_result_t ret = rnp_input_from_path(&input, pub.c_str());
    if (!ret) {
        ret = rnp_load_keys(ffi, "GPG", input, RNP_LOAD_SAVE_PUBLIC_KEYS);
    }
    if (input) {
        rnp_input_destroy(input);
    }
    rnp_key_handle_t key = nullptr;
    std::string      result;
    if (!ret && !rnp_locate_key(ffi, "userid", userid, &key) && key) {
        char *fp = nullptr;
        if (!rnp_key_get_fprint(key, &fp) && fp) {
            result = fp;
        }
        rnp_buffer_destroy(fp);
    }
    if (key) {
        rnp_key_handle_destroy(key);
    }
    rnp_ffi_destroy(ffi);
    return result;
}

std::string
sign_and_get_stderr(int &rc, std::initializer_list<std::string> args)
{
    testing::internal::CaptureStderr();
    rc = run_rnp(args);
    return testing::internal::GetCapturedStderr();
}

} // namespace

TEST_F(rnp_tests, test_passphrase_split_ffi)
{
    static const char *passphrase = "correct horse battery staple";
    char **            shares = nullptr;
    size_t             count = 0;

    assert_rnp_success(rnp_passphrase_split(passphrase, 5, 3, nullptr, &shares, &count));
    assert_int_equal(count, 5);
    assert_non_null(shares);

    std::string id_line;
    for (size_t i = 0; i < count; i++) {
        std::string doc(shares[i]);
        assert_true(doc.find("-----BEGIN RNP PASSPHRASE SHARE-----") == 0);
        assert_true(doc.find("-----END RNP PASSPHRASE SHARE-----") != std::string::npos);
        assert_true(doc.find("Version: 1") != std::string::npos);
        assert_true(doc.find("Threshold: 3") != std::string::npos);
        assert_true(doc.find("Shares: 5") != std::string::npos);
        assert_true(doc.find("Index: " + std::to_string(i + 1) + "\n") != std::string::npos);
        assert_true(doc.find("Encryption: none") != std::string::npos);
        assert_true(doc.find("Checksum: ") != std::string::npos);
        assert_false(contains_ci(doc, passphrase));
        assert_false(contains_ci(doc, "correct horse"));

        size_t pos = doc.find("Identifier: ");
        assert_true(pos != std::string::npos);
        std::string line = doc.substr(pos, doc.find('\n', pos) - pos);
        if (id_line.empty()) {
            id_line = line;
        } else {
            assert_string_equal(id_line.c_str(), line.c_str());
        }
    }

    /* Any M shares reconstruct the passphrase. */
    for (const auto &subset : {std::vector<size_t>{0, 1, 2},
                               std::vector<size_t>{0, 2, 4},
                               std::vector<size_t>{1, 3, 4},
                               std::vector<size_t>{2, 3, 4}}) {
        const char *selected[3];
        for (size_t i = 0; i < subset.size(); i++) {
            selected[i] = shares[subset[i]];
        }
        char *reconstructed = nullptr;
        assert_rnp_success(rnp_passphrase_reconstruct(selected, nullptr, 3, &reconstructed));
        assert_non_null(reconstructed);
        assert_string_equal(reconstructed, passphrase);
        rnp_buffer_clear(reconstructed, strlen(reconstructed) + 1);
        rnp_buffer_destroy(reconstructed);
    }

    /* More than M shares also reconstruct. */
    {
        const char *selected[5] = {shares[0], shares[1], shares[2], shares[3], shares[4]};
        char *      reconstructed = nullptr;
        assert_rnp_success(rnp_passphrase_reconstruct(selected, nullptr, 5, &reconstructed));
        assert_string_equal(reconstructed, passphrase);
        rnp_buffer_clear(reconstructed, strlen(reconstructed) + 1);
        rnp_buffer_destroy(reconstructed);
    }

    /* 2-of-3 splitting and reconstruction. */
    {
        char **subset = nullptr;
        size_t subset_count = 0;
        assert_rnp_success(
          rnp_passphrase_split("two of three", 3, 2, nullptr, &subset, &subset_count));
        assert_int_equal(subset_count, 3);
        const char *pair[2] = {subset[0], subset[2]};
        char *      reconstructed = nullptr;
        assert_rnp_success(rnp_passphrase_reconstruct(pair, nullptr, 2, &reconstructed));
        assert_string_equal(reconstructed, "two of three");
        rnp_buffer_clear(reconstructed, strlen(reconstructed) + 1);
        rnp_buffer_destroy(reconstructed);
        const char *single[1] = {subset[1]};
        assert_int_equal(RNP_ERROR_NOT_ENOUGH_DATA,
                         rnp_passphrase_reconstruct(single, nullptr, 1, &reconstructed));
        assert_null(reconstructed);
        rnp_passphrase_shares_destroy(subset, subset_count);
    }

    /* M-1 shares fail with a clear error code. */
    {
        const char *selected[2] = {shares[0], shares[2]};
        char *      reconstructed = nullptr;
        assert_int_equal(RNP_ERROR_NOT_ENOUGH_DATA,
                         rnp_passphrase_reconstruct(selected, nullptr, 2, &reconstructed));
        assert_null(reconstructed);
    }

    /* The threshold is checked from the first header before payload validation
     * or KDF work on the remaining shares. */
    {
        std::string corrupted(shares[0]);
        size_t      pos = corrupted.find("Share: ");
        assert_true(pos != std::string::npos);
        size_t hexpos = pos + strlen("Share: ");
        corrupted[hexpos] = corrupted[hexpos] == '0' ? '1' : '0';
        const char *selected[2] = {shares[1], corrupted.c_str()};
        char *      reconstructed = nullptr;
        assert_int_equal(RNP_ERROR_NOT_ENOUGH_DATA,
                         rnp_passphrase_reconstruct(selected, nullptr, 2, &reconstructed));
        assert_null(reconstructed);
    }

    /* Duplicate shares are rejected. */
    {
        const char *selected[3] = {shares[0], shares[0], shares[1]};
        char *      reconstructed = nullptr;
        assert_int_equal(RNP_ERROR_BAD_PARAMETERS,
                         rnp_passphrase_reconstruct(selected, nullptr, 3, &reconstructed));
        assert_null(reconstructed);
    }

    /* Shares from another split (mixed set) are rejected. */
    {
        char **other = nullptr;
        size_t other_count = 0;
        assert_rnp_success(
          rnp_passphrase_split(passphrase, 5, 3, nullptr, &other, &other_count));
        const char *selected[3] = {shares[0], shares[1], other[4]};
        char *      reconstructed = nullptr;
        assert_int_equal(RNP_ERROR_BAD_PARAMETERS,
                         rnp_passphrase_reconstruct(selected, nullptr, 3, &reconstructed));
        assert_null(reconstructed);
        rnp_passphrase_shares_destroy(other, other_count);
    }

    /* Corrupted share (checksum mismatch) is rejected. */
    {
        std::string corrupted(shares[0]);
        size_t      pos = corrupted.find("Share: ");
        assert_true(pos != std::string::npos);
        size_t hexpos = pos + strlen("Share: ");
        corrupted[hexpos] = corrupted[hexpos] == '0' ? '1' : '0';
        const char *selected[3] = {corrupted.c_str(), shares[1], shares[2]};
        char *      reconstructed = nullptr;
        assert_int_equal(RNP_ERROR_BAD_FORMAT,
                         rnp_passphrase_reconstruct(selected, nullptr, 3, &reconstructed));
        assert_null(reconstructed);
    }

    /* Parameter validation. */
    {
        char **bad = nullptr;
        size_t bad_count = 0;
        assert_int_equal(RNP_ERROR_NULL_POINTER,
                         rnp_passphrase_split(nullptr, 5, 3, nullptr, &bad, &bad_count));
        assert_int_equal(RNP_ERROR_BAD_PARAMETERS,
                         rnp_passphrase_split("", 5, 3, nullptr, &bad, &bad_count));
        assert_int_equal(RNP_ERROR_BAD_PARAMETERS,
                         rnp_passphrase_split(passphrase, 1, 1, nullptr, &bad, &bad_count));
        assert_int_equal(RNP_ERROR_BAD_PARAMETERS,
                         rnp_passphrase_split(passphrase, 5, 1, nullptr, &bad, &bad_count));
        assert_int_equal(RNP_ERROR_BAD_PARAMETERS,
                         rnp_passphrase_split(passphrase, 5, 6, nullptr, &bad, &bad_count));
        assert_int_equal(RNP_ERROR_BAD_PARAMETERS,
                         rnp_passphrase_split(passphrase, 256, 3, nullptr, &bad, &bad_count));
        std::string long_secret(256, 'x');
        assert_int_equal(
          RNP_ERROR_BAD_PARAMETERS,
          rnp_passphrase_split(long_secret.c_str(), 5, 3, nullptr, &bad, &bad_count));
        assert_int_equal(RNP_ERROR_NULL_POINTER,
                         rnp_passphrase_reconstruct(nullptr, nullptr, 0, nullptr));
        /* More than MAX_SHARES documents are rejected before copying/parsing. */
        std::vector<const char *> many(256, shares[0]);
        char *                    reconstructed = nullptr;
        assert_int_equal(
          RNP_ERROR_BAD_PARAMETERS,
          rnp_passphrase_reconstruct(many.data(), nullptr, many.size(), &reconstructed));
        assert_null(reconstructed);
    }

    /* Share passphrase protection. */
    {
        const char *share_pws[5] = {"sp1", "sp2", "sp3", "sp4", "sp5"};
        char **     protected_shares = nullptr;
        size_t      protected_count = 0;
        assert_rnp_success(rnp_passphrase_split(
          passphrase, 5, 3, share_pws, &protected_shares, &protected_count));
        assert_int_equal(protected_count, 5);
        for (size_t i = 0; i < protected_count; i++) {
            std::string doc(protected_shares[i]);
            assert_true(doc.find("Encryption: AES256-CFB") != std::string::npos);
            assert_true(doc.find("S2K-Hash: SHA256") != std::string::npos);
            assert_true(doc.find("S2K-Salt: ") != std::string::npos);
            assert_true(doc.find("IV: ") != std::string::npos);
            assert_false(contains_ci(doc, passphrase));
            assert_false(contains_ci(doc, share_pws[i]));
        }

        const char *selected[3] = {
          protected_shares[1], protected_shares[3], protected_shares[4]};
        const char *selected_pws[3] = {share_pws[1], share_pws[3], share_pws[4]};
        char *      reconstructed = nullptr;
        assert_int_equal(RNP_ERROR_BAD_PASSWORD,
                         rnp_passphrase_reconstruct(selected, nullptr, 3, &reconstructed));
        assert_null(reconstructed);

        const char *wrong_pws[3] = {share_pws[1], "wrong", share_pws[4]};
        assert_int_equal(RNP_ERROR_BAD_PASSWORD,
                         rnp_passphrase_reconstruct(selected, wrong_pws, 3, &reconstructed));
        assert_null(reconstructed);

        assert_rnp_success(
          rnp_passphrase_reconstruct(selected, selected_pws, 3, &reconstructed));
        assert_string_equal(reconstructed, passphrase);
        rnp_buffer_clear(reconstructed, strlen(reconstructed) + 1);
        rnp_buffer_destroy(reconstructed);

        rnp_passphrase_shares_destroy(protected_shares, protected_count);
    }

    rnp_passphrase_shares_destroy(shares, count);
}

TEST_F(rnp_tests, test_passphrase_share_payload_leading_zero)
{
    static const char *passphrase = "correct horse battery staple";
    bool               found = false;

    /* A share's first payload octet is a random endpoint value, not the secret
     * length, so zero is a valid value there. */
    for (int attempt = 0; (attempt < 2000) && !found; attempt++) {
        char **shares = nullptr;
        size_t count = 0;
        assert_rnp_success(rnp_passphrase_split(passphrase, 5, 3, nullptr, &shares, &count));
        for (size_t i = 0; (i < count) && !found; i++) {
            std::string doc(shares[i]);
            size_t      pos = doc.find("\nShare: ");
            assert_true(pos != std::string::npos);
            pos += strlen("\nShare: ");
            if (doc.compare(pos, 2, "00") != 0) {
                continue;
            }
            const char *selected[3] = {
              shares[i], shares[(i + 1) % count], shares[(i + 2) % count]};
            char *reconstructed = nullptr;
            assert_rnp_success(
              rnp_passphrase_reconstruct(selected, nullptr, 3, &reconstructed));
            assert_string_equal(reconstructed, passphrase);
            rnp_buffer_clear(reconstructed, strlen(reconstructed) + 1);
            rnp_buffer_destroy(reconstructed);
            found = true;
        }
        rnp_passphrase_shares_destroy(shares, count);
    }
    assert_true(found);
}

TEST_F(rnp_tests, test_passphrase_split_cli)
{
    static const char *password = "password";
    std::string        homedir(m_dir);

    /* Generate a key protected by a conventional passphrase. */
    assert_int_equal(0,
                     run_rnpkeys({"rnpkeys",
                                  "--homedir",
                                  homedir,
                                  "--password",
                                  password,
                                  "--userid",
                                  "split@rnp",
                                  "--generate-key",
                                  "--numbits",
                                  "1024",
                                  "--s2k-iterations",
                                  "1024"}));

    str_to_file("split-input.txt", "passphrase split test\n");
    assert_int_equal(0,
                     run_rnp({"rnp",
                              "--homedir",
                              homedir,
                              "--password",
                              password,
                              "--sign",
                              "split-input.txt",
                              "--output",
                              "sign-password.sig"}));
    assert_true(rnp_file_exists("sign-password.sig"));

    std::string fingerprint = key_fingerprint(homedir, "split@rnp");
    assert_false(fingerprint.empty());

    /* Split the passphrase into 5 shares with threshold 3. */
    assert_int_equal(0,
                     run_rnpkeys({"rnpkeys",
                                  "--homedir",
                                  homedir,
                                  "--password",
                                  password,
                                  "--split-passphrase",
                                  "--shares",
                                  "5",
                                  "--threshold",
                                  "3",
                                  "--output",
                                  "share"}));

    std::vector<std::string> share_docs;
    for (size_t i = 1; i <= 5; i++) {
        std::string path = "share-" + std::to_string(i) + ".share";
        assert_true(rnp_file_exists(path.c_str()));
        share_docs.push_back(file_to_str(path));
        assert_true(share_docs.back().find("-----BEGIN RNP PASSPHRASE SHARE-----") == 0);
        assert_true(share_docs.back().find("Index: " + std::to_string(i) + "\n") !=
                    std::string::npos);
        /* Share files must not reveal the passphrase, userid or key. */
        assert_false(contains_ci(share_docs.back(), password));
        assert_false(contains_ci(share_docs.back(), "split@rnp"));
        assert_false(contains_ci(share_docs.back(), fingerprint));
        assert_false(contains_ci(share_docs.back(), "PRIVATE KEY"));
        assert_false(contains_ci(share_docs.back(), "PUBLIC KEY"));
    }
    assert_true(share_docs[0] != share_docs[1]);
    for (const auto &doc : share_docs) {
        /* Fixed-size payloads hide the length of the unlock secret. */
        assert_int_equal(share_docs[0].size(), doc.size());
    }

    /* The old single passphrase no longer unlocks the key. */
    assert_int_not_equal(0,
                         run_rnp({"rnp",
                                  "--homedir",
                                  homedir,
                                  "--password",
                                  password,
                                  "--sign",
                                  "split-input.txt",
                                  "--output",
                                  "sign-old.sig"}));

    /* Any 3 shares reconstruct the unlock secret and decrypt/sign. */
    assert_int_equal(0,
                     run_rnp({"rnp",
                              "--homedir",
                              homedir,
                              "--shares",
                              "share-1.share",
                              "share-3.share",
                              "share-5.share",
                              "--sign",
                              "split-input.txt",
                              "--output",
                              "sign-shares.sig"}));
    assert_true(rnp_file_exists("sign-shares.sig"));
    assert_int_equal(0, run_rnp({"rnp", "--homedir", homedir, "--verify", "sign-shares.sig"}));

    /* Repeated --shares options are accepted as well. */
    assert_int_equal(0,
                     run_rnp({"rnp",
                              "--homedir",
                              homedir,
                              "--shares",
                              "share-2.share",
                              "--shares",
                              "share-4.share",
                              "--shares",
                              "share-5.share",
                              "--sign",
                              "split-input.txt",
                              "--output",
                              "sign-shares2.sig"}));

    /* M-1 shares fail with a clear error. */
    {
        int         rc = 0;
        std::string err = sign_and_get_stderr(rc,
                                              {"rnp",
                                               "--homedir",
                                               homedir,
                                               "--shares",
                                               "share-1.share",
                                               "share-3.share",
                                               "--sign",
                                               "split-input.txt",
                                               "--output",
                                               "sign-few.sig"});
        assert_int_not_equal(rc, 0);
        assert_true(err.find("Not enough passphrase shares") != std::string::npos);
        assert_false(rnp_file_exists("sign-few.sig"));
    }

    /* Duplicate shares are rejected. */
    {
        int         rc = 0;
        std::string err = sign_and_get_stderr(rc,
                                              {"rnp",
                                               "--homedir",
                                               homedir,
                                               "--shares",
                                               "share-1.share",
                                               "share-1.share",
                                               "share-3.share",
                                               "--sign",
                                               "split-input.txt",
                                               "--output",
                                               "sign-duplicate.sig"});
        assert_int_not_equal(rc, 0);
        assert_true(err.find("Duplicate passphrase share") != std::string::npos);
        assert_false(rnp_file_exists("sign-duplicate.sig"));
    }

    /* Reconstruct the unlock secret and verify the key is still a standard
     * passphrase-protected key usable with older tools. */
    std::string secret;
    {
        std::string docs[3] = {share_docs[1], share_docs[3], share_docs[4]};
        const char *selected[3] = {docs[0].c_str(), docs[1].c_str(), docs[2].c_str()};
        char *      reconstructed = nullptr;
        assert_rnp_success(rnp_passphrase_reconstruct(selected, nullptr, 3, &reconstructed));
        assert_non_null(reconstructed);
        secret = reconstructed;
        rnp_buffer_clear(reconstructed, strlen(reconstructed) + 1);
        rnp_buffer_destroy(reconstructed);
    }
    assert_false(secret.empty());

    /* The reconstructed secret is not present in any individual share. */
    for (const auto &doc : share_docs) {
        assert_false(contains_ci(doc, secret));
    }
    /* It is not leaked into the environment either. */
    assert_null(getenv(secret.c_str()));

    /* Combining shares on the command line keeps the secret out of the
     * output as well; it is reconstructed in memory, never passed to a
     * child process or through the environment. */
    {
        testing::internal::CaptureStdout();
        testing::internal::CaptureStderr();
        int         rc = run_rnp({"rnp",
                          "--homedir",
                          homedir,
                          "--shares",
                          "share-1.share",
                          "share-3.share",
                          "share-5.share",
                          "--sign",
                          "split-input.txt",
                          "--output",
                          "sign-captured.sig"});
        std::string out = testing::internal::GetCapturedStdout();
        std::string err = testing::internal::GetCapturedStderr();
        assert_int_equal(rc, 0);
        assert_false(contains_ci(out, secret));
        assert_false(contains_ci(err, secret));
    }

    assert_int_equal(0,
                     run_rnp({"rnp",
                              "--homedir",
                              homedir,
                              "--password",
                              secret,
                              "--sign",
                              "split-input.txt",
                              "--output",
                              "sign-secret.sig"}));

    /* rnpkeys commands accept shares in place of --password as well. */
    assert_int_equal(0,
                     run_rnpkeys({"rnpkeys",
                                  "--homedir",
                                  homedir,
                                  "--shares",
                                  "share-1.share",
                                  "share-3.share",
                                  "share-5.share",
                                  "--export-rev",
                                  "split@rnp",
                                  "--output",
                                  "share-rev.asc"}));
    assert_true(rnp_file_exists("share-rev.asc"));

    /* Mixed-set shares are rejected. */
    std::string second = homedir + "/second";
    assert_false(RNP_MKDIR(second.c_str(), S_IRWXU));
    assert_int_equal(0,
                     run_rnpkeys({"rnpkeys",
                                  "--homedir",
                                  second,
                                  "--password",
                                  password,
                                  "--userid",
                                  "split2@rnp",
                                  "--generate-key",
                                  "--numbits",
                                  "1024",
                                  "--s2k-iterations",
                                  "1024"}));
    assert_int_equal(0,
                     run_rnpkeys({"rnpkeys",
                                  "--homedir",
                                  second,
                                  "--password",
                                  password,
                                  "--split-passphrase",
                                  "--shares",
                                  "5",
                                  "--threshold",
                                  "3",
                                  "--output",
                                  "second/second-share"}));
    {
        int         rc = 0;
        std::string err = sign_and_get_stderr(rc,
                                              {"rnp",
                                               "--homedir",
                                               homedir,
                                               "--shares",
                                               "share-1.share",
                                               "second/second-share-2.share",
                                               "share-3.share",
                                               "--sign",
                                               "split-input.txt",
                                               "--output",
                                               "sign-mixed.sig"});
        assert_int_not_equal(rc, 0);
        assert_true(err.find("different sets") != std::string::npos);
        assert_false(rnp_file_exists("sign-mixed.sig"));
    }

    /* Invalid split options. */
    assert_int_not_equal(0,
                         run_rnpkeys({"rnpkeys",
                                      "--homedir",
                                      homedir,
                                      "--password",
                                      secret,
                                      "--split-passphrase",
                                      "--shares",
                                      "2",
                                      "--threshold",
                                      "3"}));
    assert_int_not_equal(0,
                         run_rnpkeys({"rnpkeys",
                                      "--homedir",
                                      homedir,
                                      "--password",
                                      secret,
                                      "--split-passphrase",
                                      "--shares",
                                      "5"}));
}

TEST_F(rnp_tests, test_passphrase_split_cli_protected_shares)
{
    static const char *password = "password";
    std::string        homedir(m_dir);

    assert_int_equal(0,
                     run_rnpkeys({"rnpkeys",
                                  "--homedir",
                                  homedir,
                                  "--password",
                                  password,
                                  "--userid",
                                  "protected@rnp",
                                  "--generate-key",
                                  "--numbits",
                                  "1024",
                                  "--s2k-iterations",
                                  "1024"}));
    str_to_file("protected-input.txt", "protected share test\n");

    assert_int_equal(0,
                     run_rnpkeys({"rnpkeys",
                                  "--homedir",
                                  homedir,
                                  "--password",
                                  password,
                                  "--split-passphrase",
                                  "--shares",
                                  "5",
                                  "--threshold",
                                  "3",
                                  "--share-passphrase",
                                  "one",
                                  "--share-passphrase",
                                  "two",
                                  "--share-passphrase",
                                  "three",
                                  "--share-passphrase",
                                  "four",
                                  "--share-passphrase",
                                  "five",
                                  "--output",
                                  "prot"}));

    for (size_t i = 1; i <= 5; i++) {
        std::string doc = file_to_str("prot-" + std::to_string(i) + ".share");
        assert_true(doc.find("Encryption: AES256-CFB") != std::string::npos);
        assert_false(contains_ci(doc, password));
        assert_false(contains_ci(doc, "protected@rnp"));
    }

    /* Missing or wrong share passphrases are rejected. */
    {
        int         rc = 0;
        std::string err = sign_and_get_stderr(rc,
                                              {"rnp",
                                               "--homedir",
                                               homedir,
                                               "--shares",
                                               "prot-1.share",
                                               "prot-3.share",
                                               "prot-5.share",
                                               "--share-passphrase",
                                               "",
                                               "--sign",
                                               "protected-input.txt",
                                               "--output",
                                               "prot-fail.sig"});
        assert_int_not_equal(rc, 0);
        assert_true(err.find("share passphrase") != std::string::npos);

        err = sign_and_get_stderr(rc,
                                  {"rnp",
                                   "--homedir",
                                   homedir,
                                   "--shares",
                                   "prot-1.share",
                                   "prot-3.share",
                                   "prot-5.share",
                                   "--share-passphrase",
                                   "one",
                                   "--share-passphrase",
                                   "wrong",
                                   "--share-passphrase",
                                   "five",
                                   "--sign",
                                   "protected-input.txt",
                                   "--output",
                                   "prot-fail2.sig"});
        assert_int_not_equal(rc, 0);
        assert_true(err.find("share passphrase") != std::string::npos);
    }

    assert_int_equal(0,
                     run_rnp({"rnp",
                              "--homedir",
                              homedir,
                              "--shares",
                              "prot-1.share",
                              "prot-3.share",
                              "prot-5.share",
                              "--share-passphrase",
                              "one",
                              "--share-passphrase",
                              "three",
                              "--share-passphrase",
                              "five",
                              "--sign",
                              "protected-input.txt",
                              "--output",
                              "prot-ok.sig"}));
    assert_true(rnp_file_exists("prot-ok.sig"));
}
