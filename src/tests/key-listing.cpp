/*
 * Copyright (c) 2026 Ribose Inc.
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
 * DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
 * SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
 * CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
 * OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
 * OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

#include "rnp_tests.h"
#include "rnp/key_listing.h"
#include "rnp/fficli.h"

#include <nlohmann/json.hpp>
#include <ctime>
#include <string>
#include <vector>

namespace {

bool
import_ring(rnp_ffi_t ffi, const char *path, uint32_t flags)
{
    rnp_input_t input = NULL;
    if (rnp_input_from_path(&input, path)) {
        return false;
    }
    bool ok = !rnp_import_keys(ffi, input, flags, NULL);
    rnp_input_destroy(input);
    return ok;
}

std::vector<rnp_key_handle_t>
key_with_subkeys(rnp_ffi_t ffi, const char *field, const char *value)
{
    std::vector<rnp_key_handle_t> handles;
    rnp_key_handle_t              primary = NULL;
    if (rnp_locate_key(ffi, field, value, &primary) || !primary) {
        return handles;
    }
    handles.push_back(primary);
    size_t count = 0;
    if (!rnp_key_get_subkey_count(primary, &count)) {
        for (size_t i = 0; i < count; i++) {
            rnp_key_handle_t sub = NULL;
            if (!rnp_key_get_subkey_at(primary, i, &sub) && sub) {
                handles.push_back(sub);
            }
        }
    }
    return handles;
}

void
destroy_handles(std::vector<rnp_key_handle_t> &handles)
{
    for (auto handle : handles) {
        rnp_key_handle_destroy(handle);
    }
    handles.clear();
}

} // namespace

TEST_F(rnp_tests, test_key_listing_helpers)
{
    using namespace rnp::listing;
    EXPECT_EQ(format_from_name("pretty"), Format::Pretty);
    EXPECT_EQ(format_from_name("gpg"), Format::Gpg);
    EXPECT_EQ(format_from_name("json"), Format::Json);
    EXPECT_EQ(format_from_name(""), Format::Pretty);
    EXPECT_EQ(group_fingerprint("BE1C4AB951F4C2F6B604C7F82FCADF05FFA501BB"),
              "be1c 4ab9 51f4 c2f6 b604 c7f8 2fca df05 ffa5 01bb");
    EXPECT_EQ(
      group_fingerprint("0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF"),
      "0123 4567 89ab cdef 0123 4567 89ab cdef 0123 4567 89ab cdef 0123 4567 89ab cdef");
    EXPECT_STREQ(normalize_algorithm("EDDSA"), "EdDSA");
    EXPECT_STREQ(normalize_algorithm("ELGAMAL"), "ElGamal");
    EXPECT_STREQ(normalize_algorithm("RSA"), "RSA");
    EXPECT_EQ(format_date(1500508800), "2017-07-20");
}

TEST_F(rnp_tests, test_key_listing_renderers)
{
    using namespace rnp::listing;

    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_true(import_ring(ffi, "data/keyrings/1/pubring.gpg", RNP_LOAD_SAVE_PUBLIC_KEYS));

    auto handles = key_with_subkeys(ffi, "keyid", "2FCADF05FFA501BB");
    ASSERT_EQ(handles.size(), 3);
    auto entries = build_entries(ffi, handles, false);
    destroy_handles(handles);
    ASSERT_EQ(entries.size(), 1);
    ASSERT_FALSE(entries[0].error);
    ASSERT_EQ(entries[0].subkeys.size(), 2);

    /* The legacy renderer reproduces the checked-in golden output byte for
     * byte; a 32-bit time_t renders the post-2038 expiration as
     * >=2038-01-19, which the _y2k38 fixture records. */
    bool        y2k38 = sizeof(time_t) <= 4;
    std::string gpg = "3 keys found\n" + render_gpg(entries, false) + "\n";
    EXPECT_EQ(gpg,
              file_to_str(y2k38 ? "data/test_cli_rnpkeys/getkey_2fcadf05ffa501bb_y2k38" :
                                  "data/test_cli_rnpkeys/getkey_2fcadf05ffa501bb"));

    /* The pretty renderer prints the grouped fingerprint, not the short key ID. */
    std::string pretty = render_pretty(entries, false);
    EXPECT_NE(pretty.find("pub  DSA 1024"), std::string::npos) << pretty;
    EXPECT_NE(pretty.find("fingerprint  be1c 4ab9 51f4 c2f6 b604 c7f8 2fca df05 ffa5 01bb"),
              std::string::npos)
      << pretty;
    EXPECT_NE(pretty.find("uid          key1-uid0"), std::string::npos) << pretty;
    EXPECT_NE(pretty.find("sub  ElGamal 1024"), std::string::npos) << pretty;
    EXPECT_NE(pretty.find(y2k38 ? "expires >=2038-01-19" : "expires 2083-05-11"),
              std::string::npos)
      << pretty;
    EXPECT_EQ(pretty.find("2fcadf05ffa501bb"), std::string::npos) << pretty;
    EXPECT_EQ(pretty.find("be1c4ab951f4c2f6b604c7f82fcadf05ffa501bb"), std::string::npos)
      << pretty;

    auto json = nlohmann::json::parse(render_json(entries));
    EXPECT_EQ(json["schema_version"], 1);
    ASSERT_EQ(json["keys"].size(), 1);
    const auto &key = json["keys"][0];
    EXPECT_EQ(key["role"], "primary");
    EXPECT_EQ(key["secret"], false);
    EXPECT_EQ(key["fingerprint"], "BE1C4AB951F4C2F6B604C7F82FCADF05FFA501BB");
    EXPECT_EQ(key["keyid"], "2FCADF05FFA501BB");
    EXPECT_EQ(key["version"], 4);
    EXPECT_EQ(key["algorithm"], "DSA");
    EXPECT_EQ(key["bits"], 1024);
    EXPECT_EQ(key["creation"], 1500569946);
    EXPECT_EQ(key["expiration"], 2076663808);
    EXPECT_EQ(key["usage"], nlohmann::json::parse(R"(["certify","sign"])"));
    EXPECT_EQ(key["valid"], true);
    EXPECT_EQ(key["expired"], false);
    EXPECT_EQ(key["revoked"], false);
    ASSERT_EQ(key["userids"].size(), 3);
    EXPECT_EQ(key["userids"][0]["userid"], "key1-uid0");
    EXPECT_EQ(key["userids"][0]["signatures"].size(), 0);
    ASSERT_EQ(key["signatures"].size(), 0);
    ASSERT_EQ(key["subkeys"].size(), 2);
    EXPECT_EQ(key["subkeys"][0]["role"], "subkey");
    EXPECT_EQ(key["subkeys"][0]["fingerprint"], "A3E94DE61A8CB229413D348E54505A936A4A970E");
    EXPECT_EQ(key["subkeys"][0]["algorithm"], "ELGAMAL");
    EXPECT_EQ(key["subkeys"][0]["usage"], nlohmann::json::parse(R"(["encrypt"])"));
    EXPECT_EQ(key["subkeys"][1]["expiration"], 0);
    EXPECT_EQ(json["summary"],
              nlohmann::json::parse(R"({"keys":3,"primary_keys":1,"subkeys":2})"));

    assert_rnp_success(rnp_ffi_destroy(ffi));
}

TEST_F(rnp_tests, test_key_listing_secret_and_signatures)
{
    using namespace rnp::listing;

    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_true(import_ring(ffi, "data/keyrings/1/secring.gpg", RNP_LOAD_SAVE_SECRET_KEYS));

    auto handles = key_with_subkeys(ffi, "keyid", "2FCADF05FFA501BB");
    ASSERT_EQ(handles.size(), 3);
    auto entries = build_entries(ffi, handles, true);
    destroy_handles(handles);
    ASSERT_EQ(entries.size(), 1);
    ASSERT_EQ(entries[0].subkeys.size(), 2);

    std::string gpg = render_gpg(entries, true);
    EXPECT_EQ(gpg.find("sec   1024/DSA 2fcadf05ffa501bb"), 1u) << gpg;
    EXPECT_NE(gpg.find("ssb   1024/ElGamal 54505a936a4a970e"), std::string::npos) << gpg;
    EXPECT_NE(gpg.find("sig           2fcadf05ffa501bb"), std::string::npos) << gpg;

    std::string pretty = render_pretty(entries, true);
    EXPECT_NE(pretty.find("sec  DSA 1024"), std::string::npos) << pretty;
    EXPECT_NE(pretty.find("ssb  ElGamal 1024"), std::string::npos) << pretty;
    EXPECT_NE(pretty.find("sig          2fcadf05ffa501bb"), std::string::npos) << pretty;

    auto        json = nlohmann::json::parse(render_json(entries));
    const auto &key = json["keys"][0];
    EXPECT_EQ(key["secret"], true);
    EXPECT_EQ(key["subkeys"][0]["secret"], true);
    ASSERT_FALSE(key["userids"][0]["signatures"].empty());
    EXPECT_EQ(key["userids"][0]["signatures"][0]["keyid"], "2FCADF05FFA501BB");
    EXPECT_EQ(key["userids"][0]["signatures"][0]["status"], "valid");
    EXPECT_FALSE(key["subkeys"][0]["signatures"].empty());

    assert_rnp_success(rnp_ffi_destroy(ffi));
}

TEST_F(rnp_tests, test_key_listing_state_flags)
{
    using namespace rnp::listing;

    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_true(
      import_ring(ffi, "data/test_key_audit/keyring.asc", RNP_LOAD_SAVE_PUBLIC_KEYS));

    auto revoked_handles = key_with_subkeys(ffi, "userid", "revoked@audit");
    ASSERT_FALSE(revoked_handles.empty());
    auto revoked_entries = build_entries(ffi, revoked_handles, false);
    destroy_handles(revoked_handles);
    ASSERT_EQ(revoked_entries.size(), 1);
    EXPECT_TRUE(revoked_entries[0].key.revoked);
    EXPECT_FALSE(revoked_entries[0].key.valid);
    std::string pretty = render_pretty(revoked_entries, false);
    EXPECT_NE(pretty.find(", revoked"), std::string::npos) << pretty;

    auto expired_handles = key_with_subkeys(ffi, "userid", "expired@audit");
    ASSERT_FALSE(expired_handles.empty());
    auto expired_entries = build_entries(ffi, expired_handles, false);
    destroy_handles(expired_handles);
    ASSERT_EQ(expired_entries.size(), 1);
    EXPECT_TRUE(expired_entries[0].key.expired);
    pretty = render_pretty(expired_entries, false);
    EXPECT_NE(pretty.find(", expired "), std::string::npos) << pretty;
    auto json = nlohmann::json::parse(render_json(expired_entries));
    EXPECT_EQ(json["keys"][0]["expired"], true);
    EXPECT_EQ(json["keys"][0]["valid"], false);

    assert_rnp_success(rnp_ffi_destroy(ffi));
}
