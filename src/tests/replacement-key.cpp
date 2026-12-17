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

/*
 * @brief Tests for the interpretation of the Replacement Key subpacket
 * (draft-ietf-openpgp-replacementkey, revision 09): selection of the current
 * subpacket (section 4.2), target resolution with SHA3-256 imprint
 * verification (section 4.1.1), Identity Equivalence Bindings (section 5.1),
 * and FFI exposure. Includes the draft's appendix E test vectors.
 */

#include <gtest/gtest.h>
#include <memory>
#include <vector>
#include <rnp/rnp.h>
#include <rekey/rnp_key_store.h>
#include "rnp_tests.h"
#include "support.h"
#include "key.hpp"
#include "keygen.hpp"
#include "sig_subpacket.hpp"
#include "crypto/mem.h"
#include "crypto/signatures.h"
#include "librepgp/stream-sig.h"
#include "librepgp/stream-ctx.h"
#include "librepgp/stream-common.h"
#include "ffi-priv-types.h"

using ReplacementKey = pgp::pkt::sigsub::ReplacementKey;
using ReplacementTarget = ReplacementKey::Target;
using ReplacementRawPtr = pgp::pkt::sigsub::RawPtr;
using rnp::UserID;

namespace {

class ScopedContextTime {
    rnp::SecurityContext &ctx_;

  public:
    ScopedContextTime(rnp::SecurityContext &ctx, uint64_t time) : ctx_(ctx)
    {
        ctx_.set_time(time);
    }
    ~ScopedContextTime()
    {
        ctx_.set_time(0);
    }
    void
    set(uint64_t time)
    {
        ctx_.set_time(time);
    }
};

static bool
generate_eddsa_key(rnp::SecurityContext &ctx, const char *uid, rnp::Key &sec, rnp::Key &pub)
{
    rnp::KeygenParams keygen(PGP_PKA_EDDSA, ctx);
    rnp::CertParams   cert;
    cert.userid = uid;
    cert.flags = PGP_KF_CERTIFY | PGP_KF_SIGN;
    return keygen.generate(cert, sec, pub);
}

static std::unique_ptr<ReplacementKey>
make_replacement_key(const std::vector<const rnp::Key *> &targets,
                     bool                                 backward,
                     bool                                 hashed = true)
{
    std::unique_ptr<ReplacementKey> rk(new ReplacementKey(hashed, false));
    rk->set_raw_class(backward ? ReplacementKey::FLAG_BACKWARD_REFERENCES : 0);
    std::vector<ReplacementTarget> records;
    for (const auto *key : targets) {
        ReplacementTarget target;
        target.version = static_cast<uint8_t>(key->version());
        target.fingerprint = key->fp().vec();
        target.imprint = rnp::replacement_key_imprint(*key);
        records.push_back(std::move(target));
    }
    rk->set_targets(records);
    return rk;
}

static ReplacementRawPtr
make_raw_replacement_key(const std::vector<uint8_t> &body)
{
    auto sub = pgp::pkt::sigsub::Raw::create(100, true, false);
    if (!sub || !sub->parse(body.data(), body.size())) {
        return nullptr;
    }
    return sub;
}

static rnp_key_handle_t
locate_key_by_fp(rnp_ffi_t ffi, const rnp::Key &key)
{
    auto             hex = rnp::bin_to_hex(key.fp().data(), key.fp().size());
    rnp_key_handle_t handle = NULL;
    if (rnp_locate_key(ffi, "fingerprint", hex.c_str(), &handle) != RNP_SUCCESS) {
        return NULL;
    }
    return handle;
}

static pgp::pkt::Signature
make_direct_sig(rnp::SecurityContext &           ctx,
                rnp::Key &                       signer,
                rnp::Key &                       key,
                uint64_t                         creation,
                std::vector<ReplacementRawPtr> &&subs = {})
{
    pgp::pkt::Signature sig;
    signer.sign_init(ctx.rng, sig, PGP_HASH_SHA256, creation, key.version());
    sig.set_type(PGP_SIG_DIRECT);
    for (auto &sub : subs) {
        sig.add_subpkt(std::move(sub), false);
    }
    signer.sign_direct(key.pkt(), sig, ctx);
    return sig;
}

static pgp::pkt::Signature
make_revocation_sig(rnp::SecurityContext &           ctx,
                    rnp::Key &                       signer,
                    rnp::Key &                       key,
                    uint64_t                         creation,
                    pgp_revocation_type_t            code,
                    std::vector<ReplacementRawPtr> &&subs = {},
                    uint32_t                         expiration = 0)
{
    pgp::pkt::Signature sig;
    signer.sign_init(ctx.rng, sig, PGP_HASH_SHA256, creation, key.version());
    sig.set_type(PGP_SIG_REV_KEY);
    sig.set_revocation_reason(code, "");
    if (expiration) {
        sig.set_expiration(expiration);
    }
    for (auto &sub : subs) {
        sig.add_subpkt(std::move(sub), false);
    }
    signer.sign_direct(key.pkt(), sig, ctx);
    return sig;
}

} // namespace

TEST_F(rnp_tests, replacement_key_draft_vector_minimal)
{
#if defined(ENABLE_CRYPTO_REFRESH)
    /* Appendix E.1: a deprecated v4 RSA1024 key and its v6 Ed25519 replacement,
     * both unrevoked, with a paired forward/backward reference. */
    rnp::KeyStore ring("data/replacementkey/draft-ietf-openpgp-replacementkey-09-e1.asc",
                       global_ctx);
    assert_true(ring.load());
    auto *dep = rnp_tests_get_key_by_fpr(&ring, "0f0bfb42b3b08bece556fffcc181c053de849bf2");
    auto *rep = rnp_tests_get_key_by_fpr(
      &ring, "cb186c4f0609a697e4d52dfa6c722b0c1f1e27c18a56708f6525ec27bad9acc9");
    assert_non_null(dep);
    assert_non_null(rep);

    const auto *rk = dep->current_replacement_key();
    assert_non_null(rk);
    assert_false(rk->backward_references());
    assert_int_equal(rk->targets().size(), 1);
    assert_true(rk->targets()[0].understood());
    assert_int_equal(rk->targets()[0].version, 6);
    assert_true(rk->targets()[0].fingerprint == rep->fp().vec());
    assert_true(dep->replacement_key_refers_to(*rep));
    assert_false(dep->replacement_key_refers_to(*dep));
    assert_true(dep->replacement_key_bound(*rep, global_ctx.time()));
    assert_true(rep->replacement_key_bound(*dep, global_ctx.time()));

    const auto *rrk = rep->current_replacement_key();
    assert_non_null(rrk);
    assert_true(rrk->backward_references());
    assert_int_equal(rrk->targets().size(), 1);
    assert_true(rrk->targets()[0].understood());
    assert_int_equal(rrk->targets()[0].version, 4);
    assert_true(rrk->targets()[0].fingerprint == dep->fp().vec());
    assert_true(rep->replacement_key_refers_to(*dep));

    auto resolved = rnp::resolve_replacement_keys(ring, *dep);
    assert_int_equal(resolved.size(), 1);
    assert_true(resolved[0] == rep);
    resolved = rnp::resolve_replacement_keys(ring, *rep);
    assert_int_equal(resolved.size(), 1);
    assert_true(resolved[0] == dep);

    /* Target matching verifies the SHA3-256 imprint, not just the fingerprint. */
    auto target = rrk->targets()[0];
    assert_true(rnp::replacement_key_target_matches(*dep, target));
    target.imprint[0] ^= 1;
    assert_false(rnp::replacement_key_target_matches(*dep, target));
    target = rrk->targets()[0];
    target.fingerprint[0] ^= 1;
    assert_false(rnp::replacement_key_target_matches(*dep, target));
    target = rrk->targets()[0];
    target.version = 6;
    assert_false(rnp::replacement_key_target_matches(*dep, target));
    target = rrk->targets()[0];
    target.raw = target.fingerprint;
    assert_false(target.understood());
    assert_false(rnp::replacement_key_target_matches(*dep, target));
#endif
}

TEST_F(rnp_tests, replacement_key_draft_vector_complex)
{
#if defined(ENABLE_CRYPTO_REFRESH)
    /* Appendix E.2: two deprecated keys (one revoked with "Key is superseded")
     * and a v6 replacement key carrying a backward reference to both in
     * decreasing preference order. The replacement also has an older direct
     * key signature without the subpacket. */
    rnp::KeyStore ring("data/replacementkey/draft-ietf-openpgp-replacementkey-09-e2.asc",
                       global_ctx);
    assert_true(ring.load());
    auto *alice = rnp_tests_get_key_by_fpr(&ring, "eb85bb5fa33a75e15e944e63f231550c4f47e38e");
    auto *bob = rnp_tests_get_key_by_fpr(&ring, "d1a66e1a23b182c9980f788cfbfcc82a015e7330");
    auto *david = rnp_tests_get_key_by_fpr(
      &ring, "4199d9eaa6682a78d5a534f62bf76222a54e4debc785dbe6a6c5b34586026fe2");
    assert_non_null(alice);
    assert_non_null(bob);
    assert_non_null(david);

    /* Alice is revoked with "Key is superseded", so her current subpacket
     * comes from the Key Revocation signature. */
    assert_true(alice->revoked());
    assert_int_equal(alice->revocation().code, PGP_REVOCATION_SUPERSEDED);
    const auto *ark = alice->current_replacement_key();
    assert_non_null(ark);
    assert_false(ark->backward_references());
    assert_int_equal(ark->targets().size(), 1);
    assert_true(ark->targets()[0].fingerprint == david->fp().vec());

    /* Bob is not revoked, so his current subpacket comes from his direct
     * key signature. */
    assert_false(bob->revoked());
    const auto *brk = bob->current_replacement_key();
    assert_non_null(brk);
    assert_false(brk->backward_references());
    assert_int_equal(brk->targets().size(), 1);
    assert_true(brk->targets()[0].fingerprint == david->fp().vec());

    /* David's newer direct signature carries the backward reference; the
     * older one (without the subpacket) must not shadow it. */
    const auto *drk = david->current_replacement_key();
    assert_non_null(drk);
    assert_true(drk->backward_references());
    assert_int_equal(drk->targets().size(), 2);
    assert_true(drk->targets()[0].fingerprint == alice->fp().vec());
    assert_true(drk->targets()[1].fingerprint == bob->fp().vec());

    assert_true(alice->replacement_key_refers_to(*david));
    assert_true(bob->replacement_key_refers_to(*david));
    assert_true(david->replacement_key_refers_to(*alice));
    assert_true(david->replacement_key_refers_to(*bob));
    assert_false(alice->replacement_key_refers_to(*bob));
    assert_true(alice->replacement_key_bound(*david, global_ctx.time()));
    assert_true(bob->replacement_key_bound(*david, global_ctx.time()));
    assert_true(david->replacement_key_bound(*alice, global_ctx.time()));
    assert_true(david->replacement_key_bound(*bob, global_ctx.time()));
    /* Binding checks only direct pairs: Alice and Bob are each bound to David
     * but not to each other; callers may follow chains for transitivity. */
    assert_false(alice->replacement_key_bound(*bob, global_ctx.time()));

    auto resolved = rnp::resolve_replacement_keys(ring, *alice);
    assert_int_equal(resolved.size(), 1);
    assert_true(resolved[0] == david);
    resolved = rnp::resolve_replacement_keys(ring, *bob);
    assert_int_equal(resolved.size(), 1);
    assert_true(resolved[0] == david);
    /* Backward targets preserve the decreasing-preference order. */
    resolved = rnp::resolve_replacement_keys(ring, *david);
    assert_int_equal(resolved.size(), 2);
    assert_true(resolved[0] == alice);
    assert_true(resolved[1] == bob);
#endif
}

TEST_F(rnp_tests, replacement_key_v4_fixed_imprint_kat)
{
    /* Fixed v4 Ed25519 key fixture: the SHA3-256 imprint over the normalized
     * public key packet sequence is an independently computed constant. */
    rnp::KeyStore ring("data/test_stream_key_load/ecc-25519-pub.asc", global_ctx);
    assert_true(ring.load());
    const rnp::Key *key = nullptr;
    for (const auto &k : ring.keys) {
        if (k.is_primary()) {
            key = &k;
            break;
        }
    }
    assert_non_null(key);
    assert_int_equal(key->version(), PGP_V4);
    auto fphex = rnp::bin_to_hex(key->fp().data(), key->fp().size());
    assert_string_equal(fphex.c_str(), "21FC68274AAE3B5DE39A4277CC786278981B0728");
    auto imprint = rnp::replacement_key_imprint(*key);
    auto imhex = rnp::bin_to_hex(imprint);
    assert_string_equal(imhex.c_str(),
                        "85935BBF73ACF7B77CBBBD56AB275923C3C312A3593F2D0BA4AEAFA86D7642B2");

    /* Fixed Replacement Key subpacket bytes: forward reference with one v4
     * target record carrying the above fingerprint and imprint. */
    uint8_t fpbin[20];
    uint8_t imbin[32];
    assert_int_equal(
      rnp::hex_decode("21FC68274AAE3B5DE39A4277CC786278981B0728", fpbin, sizeof(fpbin)),
      sizeof(fpbin));
    assert_int_equal(
      rnp::hex_decode("85935BBF73ACF7B77CBBBD56AB275923C3C312A3593F2D0BA4AEAFA86D7642B2",
                      imbin,
                      sizeof(imbin)),
      sizeof(imbin));
    std::vector<uint8_t> bytes = {0x00, 1 + 20 + 32, 4};
    bytes.insert(bytes.end(), fpbin, fpbin + sizeof(fpbin));
    bytes.insert(bytes.end(), imbin, imbin + sizeof(imbin));
    auto sub = pgp::pkt::sigsub::Raw::create(100, true, false);
    assert_non_null(sub);
    assert_true(sub->parse(bytes.data(), bytes.size()));
    const auto *rk = dynamic_cast<const ReplacementKey *>(sub.get());
    assert_non_null(rk);
    assert_false(rk->malformed());
    assert_int_equal(rk->targets().size(), 1);
    assert_true(rk->targets()[0].understood());
    assert_true(rnp::replacement_key_target_matches(*key, rk->targets()[0]));
}

TEST_F(rnp_tests, replacement_key_v5_target)
{
    ScopedContextTime clock(global_ctx, 1780000000);
    rnp::KeyStore     v5ring("data/test_stream_key_load/v5-rsa-pub.asc", global_ctx);
    assert_true(v5ring.load());
    rnp::Key *v5 = nullptr;
    for (auto &k : v5ring.keys) {
        if (k.is_primary()) {
            v5 = &k;
            break;
        }
    }
    assert_non_null(v5);
    assert_int_equal(v5->version(), PGP_V5);
    assert_int_equal(v5->fp().size(), ReplacementKey::V5_FINGERPRINT_LEN);

    ReplacementTarget target;
    target.version = static_cast<uint8_t>(PGP_V5);
    target.fingerprint = v5->fp().vec();
    target.imprint = rnp::replacement_key_imprint(*v5);
    assert_true(target.understood());
    assert_true(rnp::replacement_key_target_matches(*v5, target));
    target.imprint[0] ^= 1;
    assert_false(rnp::replacement_key_target_matches(*v5, target));
    target.imprint[0] ^= 1;

    /* A v4 key's forward reference may target a v5 replacement key. */
    rnp::Key secA;
    rnp::Key pubA;
    assert_true(generate_eddsa_key(global_ctx, "A <a@example>", secA, pubA));
    clock.set(1780000500);
    std::unique_ptr<ReplacementKey> rk(new ReplacementKey(true, false));
    rk->set_targets({target});
    std::vector<ReplacementRawPtr> subs;
    subs.push_back(std::move(rk));
    auto sig = make_direct_sig(global_ctx, secA, pubA, 1780000100, std::move(subs));
    pubA.add_sig(sig, UserID::None);
    assert_true(pubA.refresh_data(global_ctx));
    assert_true(pubA.replacement_key_refers_to(*v5));

    rnp::KeyStore ring(global_ctx);
    assert_non_null(ring.add_key(pubA));
    assert_non_null(ring.add_key(*v5));
    auto resolved = rnp::resolve_replacement_keys(ring, *ring.get_key(pubA.fp()));
    assert_int_equal(resolved.size(), 1);
    assert_true(resolved[0]->fp() == v5->fp());
}

TEST_F(rnp_tests, replacement_key_malformed_subpacket_ignored_by_signature)
{
    ScopedContextTime clock(global_ctx, 1780000000);
    rnp::Key          secA;
    rnp::Key          pubA;
    assert_true(generate_eddsa_key(global_ctx, "A <a@example>", secA, pubA));
    clock.set(1780000500);

    std::vector<ReplacementRawPtr> subs;
    subs.push_back(make_raw_replacement_key({0x00})); /* zero target records */
    assert_non_null(subs.back());
    auto sig = make_direct_sig(global_ctx, secA, pubA, 1780000100, std::move(subs));

    /* The signature parses from the wire and still verifies. */
    auto         bytes = sig.write();
    pgp_source_t src;
    assert_rnp_success(init_mem_src(&src, bytes.data(), bytes.size(), false));
    pgp::pkt::Signature parsed;
    assert_rnp_success(parsed.parse(src));
    src.close();
    auto hash = signature_hash_direct(parsed, pubA.pkt());
    auto validity = signature_validate(parsed, *pubA.material(), *hash, global_ctx);
    assert_true(validity.errors().empty());
    auto *sub = parsed.get_subpkt(pgp::pkt::sigsub::Type::Private_100, true);
    assert_non_null(sub);
    const auto *rk = dynamic_cast<const ReplacementKey *>(sub);
    assert_non_null(rk);
    assert_true(rk->malformed());

    /* Malformed subpackets are ignored for replacement-key interpretation. */
    pubA.add_sig(parsed, UserID::None);
    assert_true(pubA.refresh_data(global_ctx));
    assert_null(pubA.current_replacement_key());

    /* Mixed valid and malformed duplicate subpackets are all disregarded
     * (section 4.2), regardless of order. */
    rnp::Key secB;
    rnp::Key pubB;
    assert_true(generate_eddsa_key(global_ctx, "B <b@example>", secB, pubB));
    for (bool malformed_first : {false, true}) {
        std::vector<ReplacementRawPtr> dup;
        if (malformed_first) {
            dup.push_back(make_raw_replacement_key({0x00}));
            dup.push_back(make_replacement_key({&pubB}, false));
        } else {
            dup.push_back(make_replacement_key({&pubB}, false));
            dup.push_back(make_raw_replacement_key({0x00}));
        }
        auto dup_sig = make_direct_sig(
          global_ctx, secA, pubA, malformed_first ? 1780000140 : 1780000120, std::move(dup));
        pubA.add_sig(dup_sig, UserID::None);
        assert_true(pubA.refresh_data(global_ctx));
        assert_null(pubA.current_replacement_key());
        assert_false(pubA.replacement_key_refers_to(pubB));
    }
}

TEST_F(rnp_tests, replacement_key_equal_creation_tie_break)
{
    ScopedContextTime clock(global_ctx, 1780000000);
    rnp::Key          secA;
    rnp::Key          pubA;
    rnp::Key          secB;
    rnp::Key          pubB;
    assert_true(generate_eddsa_key(global_ctx, "A <a@example>", secA, pubA));
    assert_true(generate_eddsa_key(global_ctx, "B <b@example>", secB, pubB));
    clock.set(1780000500);

    std::vector<ReplacementRawPtr> subs;
    subs.push_back(make_replacement_key({&pubB}, false));
    auto sig_with = make_direct_sig(global_ctx, secA, pubA, 1780000100, std::move(subs));
    auto sig_without = make_direct_sig(global_ctx, secA, pubA, 1780000100);

    /* Equal creation times prefer the signature carrying the Replacement Key
     * subpacket, independently of packet order. */
    rnp::Key pubA_rev = pubA;
    pubA.add_sig(sig_without, UserID::None);
    pubA.add_sig(sig_with, UserID::None);
    assert_true(pubA.refresh_data(global_ctx));
    assert_non_null(pubA.current_replacement_key());
    assert_true(pubA.replacement_key_refers_to(pubB));

    pubA_rev.add_sig(sig_with, UserID::None);
    pubA_rev.add_sig(sig_without, UserID::None);
    assert_true(pubA_rev.refresh_data(global_ctx));
    assert_non_null(pubA_rev.current_replacement_key());
    assert_true(pubA_rev.replacement_key_refers_to(pubB));
}

TEST_F(rnp_tests, replacement_key_binding_overridden_by_newer_direct_sig)
{
    ScopedContextTime clock(global_ctx, 1780000000);
    rnp::Key          secA;
    rnp::Key          pubA;
    rnp::Key          secB;
    rnp::Key          pubB;
    rnp::Key          secC;
    rnp::Key          pubC;
    assert_true(generate_eddsa_key(global_ctx, "A <a@example>", secA, pubA));
    assert_true(generate_eddsa_key(global_ctx, "B <b@example>", secB, pubB));
    assert_true(generate_eddsa_key(global_ctx, "C <c@example>", secC, pubC));
    clock.set(1780000500);

    std::vector<ReplacementRawPtr> subs;
    subs.push_back(make_replacement_key({&pubB}, false));
    auto sig = make_direct_sig(global_ctx, secA, pubA, 1780000100, std::move(subs));
    pubA.add_sig(sig, UserID::None);
    assert_true(pubA.refresh_data(global_ctx));
    subs.clear();
    subs.push_back(make_replacement_key({&pubA}, true));
    sig = make_direct_sig(global_ctx, secB, pubB, 1780000100, std::move(subs));
    pubB.add_sig(sig, UserID::None);
    assert_true(pubB.refresh_data(global_ctx));
    assert_true(pubA.replacement_key_bound(pubB, global_ctx.time()));
    assert_true(pubB.replacement_key_bound(pubA, global_ctx.time()));

    /* A newer direct self-signature without a Replacement Key subpacket
     * overrides the binding. */
    sig = make_direct_sig(global_ctx, secB, pubB, 1780000200);
    pubB.add_sig(sig, UserID::None);
    assert_true(pubB.refresh_data(global_ctx));
    assert_null(pubB.current_replacement_key());
    assert_false(pubA.replacement_key_bound(pubB, global_ctx.time()));
    assert_false(pubB.replacement_key_bound(pubA, global_ctx.time()));

    /* Restore the binding with a newer backward reference. */
    subs.clear();
    subs.push_back(make_replacement_key({&pubA}, true));
    sig = make_direct_sig(global_ctx, secB, pubB, 1780000300, std::move(subs));
    pubB.add_sig(sig, UserID::None);
    assert_true(pubB.refresh_data(global_ctx));
    assert_true(pubA.replacement_key_bound(pubB, global_ctx.time()));

    /* A newer direct self-signature referring elsewhere overrides it too. */
    subs.clear();
    subs.push_back(make_replacement_key({&pubC}, true));
    sig = make_direct_sig(global_ctx, secB, pubB, 1780000400, std::move(subs));
    pubB.add_sig(sig, UserID::None);
    assert_true(pubB.refresh_data(global_ctx));
    assert_true(pubB.replacement_key_refers_to(pubC));
    assert_false(pubB.replacement_key_refers_to(pubA));
    assert_false(pubA.replacement_key_bound(pubB, global_ctx.time()));
    assert_false(pubB.replacement_key_bound(pubA, global_ctx.time()));
}

TEST_F(rnp_tests, replacement_key_non_primary_keys_ignored)
{
    rnp::KeyStore ring("data/test_stream_key_load/ecc-p256-pub.asc", global_ctx);
    assert_true(ring.load());
    const rnp::Key *primary = nullptr;
    const rnp::Key *subkey = nullptr;
    for (const auto &k : ring.keys) {
        if (k.is_primary()) {
            primary = &k;
        } else {
            subkey = &k;
        }
    }
    assert_non_null(primary);
    assert_non_null(subkey);
    assert_null(subkey->current_replacement_key());
    assert_false(subkey->replacement_key_refers_to(*primary));
    assert_false(primary->replacement_key_refers_to(*subkey));
    assert_false(subkey->replacement_key_bound(*primary, global_ctx.time()));
    assert_false(primary->replacement_key_bound(*subkey, global_ctx.time()));
}

TEST_F(rnp_tests, replacement_key_selects_most_recent_direct_sig)
{
    ScopedContextTime clock(global_ctx, 1780000000);
    rnp::Key          secA;
    rnp::Key          pubA;
    rnp::Key          secB;
    rnp::Key          pubB;
    assert_true(generate_eddsa_key(global_ctx, "A <a@example>", secA, pubA));
    assert_true(generate_eddsa_key(global_ctx, "B <b@example>", secB, pubB));
    clock.set(1780000300);

    std::vector<ReplacementRawPtr> subs;
    subs.push_back(make_replacement_key({&pubB}, false));
    auto sig = make_direct_sig(global_ctx, secA, pubA, 1780000100, std::move(subs));
    pubA.add_sig(sig, UserID::None);
    assert_true(pubA.refresh_data(global_ctx));
    auto *rk = pubA.current_replacement_key();
    assert_non_null(rk);
    assert_false(rk->backward_references());
    assert_true(pubA.replacement_key_refers_to(pubB));

    /* A newer direct key signature without the subpacket leaves no current
     * Replacement Key subpacket (section 4.2). */
    sig = make_direct_sig(global_ctx, secA, pubA, 1780000200);
    pubA.add_sig(sig, UserID::None);
    assert_true(pubA.refresh_data(global_ctx));
    assert_null(pubA.current_replacement_key());
    assert_false(pubA.replacement_key_refers_to(pubB));

    /* Two Replacement Key subpackets in one signature must all be disregarded. */
    subs.clear();
    subs.push_back(make_replacement_key({&pubB}, false));
    subs.push_back(make_replacement_key({&pubB}, false));
    sig = make_direct_sig(global_ctx, secA, pubA, 1780000230, std::move(subs));
    pubA.add_sig(sig, UserID::None);
    assert_true(pubA.refresh_data(global_ctx));
    assert_null(pubA.current_replacement_key());

    /* A newer valid direct signature restores the current subpacket. */
    subs.clear();
    subs.push_back(make_replacement_key({&pubB}, false));
    sig = make_direct_sig(global_ctx, secA, pubA, 1780000260, std::move(subs));
    pubA.add_sig(sig, UserID::None);
    assert_true(pubA.refresh_data(global_ctx));
    rk = pubA.current_replacement_key();
    assert_non_null(rk);
    assert_true(pubA.replacement_key_refers_to(pubB));

    /* An invalid newer direct signature must not override the valid one. */
    subs.clear();
    subs.push_back(make_replacement_key({&pubB}, true));
    sig = make_direct_sig(global_ctx, secA, pubA, 1780000280, std::move(subs));
    assert_false(sig.material_buf.empty());
    sig.material_buf.back() ^= 1;
    pubA.add_sig(sig, UserID::None);
    assert_true(pubA.refresh_data(global_ctx));
    rk = pubA.current_replacement_key();
    assert_non_null(rk);
    assert_false(rk->backward_references());
    assert_true(pubA.replacement_key_refers_to(pubB));

    /* A Replacement Key subpacket outside the hashed area is ignored
     * (section 3). */
    subs.clear();
    subs.push_back(make_replacement_key({&pubB}, true, false));
    sig = make_direct_sig(global_ctx, secA, pubA, 1780000290, std::move(subs));
    pubA.add_sig(sig, UserID::None);
    assert_true(pubA.refresh_data(global_ctx));
    assert_null(pubA.current_replacement_key());
}

TEST_F(rnp_tests, replacement_key_selects_revocation_when_superseded)
{
    ScopedContextTime clock(global_ctx, 1780000000);
    rnp::Key          secA;
    rnp::Key          pubA;
    rnp::Key          secB;
    rnp::Key          pubB;
    rnp::Key          secC;
    rnp::Key          pubC;
    assert_true(generate_eddsa_key(global_ctx, "A <a@example>", secA, pubA));
    assert_true(generate_eddsa_key(global_ctx, "B <b@example>", secB, pubB));
    assert_true(generate_eddsa_key(global_ctx, "C <c@example>", secC, pubC));
    clock.set(1780000400);

    /* Direct-key signature first. */
    std::vector<ReplacementRawPtr> subs;
    subs.push_back(make_replacement_key({&pubB}, false));
    auto sig = make_direct_sig(global_ctx, secA, pubA, 1780000100, std::move(subs));
    pubA.add_sig(sig, UserID::None);
    assert_true(pubA.refresh_data(global_ctx));
    assert_true(pubA.replacement_key_refers_to(pubB));

    /* Once revoked with "Key is superseded", the current subpacket is taken
     * from the most recent valid Key Revocation signature, not the direct-key
     * signature. */
    subs.clear();
    subs.push_back(make_replacement_key({&pubC}, false));
    auto rev = make_revocation_sig(
      global_ctx, secA, pubA, 1780000200, PGP_REVOCATION_SUPERSEDED, std::move(subs));
    pubA.add_sig(rev, UserID::None);
    assert_true(pubA.refresh_data(global_ctx));
    assert_true(pubA.revoked());
    assert_int_equal(pubA.revocation().code, PGP_REVOCATION_SUPERSEDED);
    assert_true(pubA.replacement_key_refers_to(pubC));
    assert_false(pubA.replacement_key_refers_to(pubB));

    /* A newer valid revocation without the subpacket yields no current one. */
    rev = make_revocation_sig(global_ctx, secA, pubA, 1780000250, PGP_REVOCATION_SUPERSEDED);
    pubA.add_sig(rev, UserID::None);
    assert_true(pubA.refresh_data(global_ctx));
    assert_null(pubA.current_replacement_key());

    /* The most recent valid revocation has a different reason: its Replacement
     * Key subpacket must be ignored (section 5.3). */
    subs.clear();
    subs.push_back(make_replacement_key({&pubC}, false));
    rev = make_revocation_sig(
      global_ctx, secA, pubA, 1780000270, PGP_REVOCATION_RETIRED, std::move(subs));
    pubA.add_sig(rev, UserID::None);
    assert_true(pubA.refresh_data(global_ctx));
    assert_int_equal(pubA.revocation().code, PGP_REVOCATION_SUPERSEDED);
    assert_null(pubA.current_replacement_key());

    /* A newer superseded revocation with an RKSP becomes current again. */
    subs.clear();
    subs.push_back(make_replacement_key({&pubC}, false));
    rev = make_revocation_sig(
      global_ctx, secA, pubA, 1780000290, PGP_REVOCATION_SUPERSEDED, std::move(subs));
    pubA.add_sig(rev, UserID::None);
    assert_true(pubA.refresh_data(global_ctx));
    assert_true(pubA.replacement_key_refers_to(pubC));

    /* Revoked with any other reason: no current Replacement Key subpacket,
     * even if the revocation carries one. */
    rnp::Key secD;
    rnp::Key pubD;
    assert_true(generate_eddsa_key(global_ctx, "D <d@example>", secD, pubD));
    clock.set(1780000600);
    subs.clear();
    subs.push_back(make_replacement_key({&pubB}, false));
    rev = make_revocation_sig(
      global_ctx, secD, pubD, 1780000500, PGP_REVOCATION_RETIRED, std::move(subs));
    pubD.add_sig(rev, UserID::None);
    assert_true(pubD.refresh_data(global_ctx));
    assert_true(pubD.revoked());
    assert_int_equal(pubD.revocation().code, PGP_REVOCATION_RETIRED);
    assert_null(pubD.current_replacement_key());
}

TEST_F(rnp_tests, replacement_key_resolution_and_binding)
{
    ScopedContextTime clock(global_ctx, 1780000000);
    rnp::Key          secA;
    rnp::Key          pubA;
    rnp::Key          secB;
    rnp::Key          pubB;
    rnp::Key          secC;
    rnp::Key          pubC;
    assert_true(generate_eddsa_key(global_ctx, "A <a@example>", secA, pubA));
    assert_true(generate_eddsa_key(global_ctx, "B <b@example>", secB, pubB));
    assert_true(generate_eddsa_key(global_ctx, "C <c@example>", secC, pubC));
    clock.set(1780000500);

    /* Imprint is SHA3-256 over the normalized key packet sequence. */
    const auto imprint = rnp::replacement_key_imprint(pubB);
    assert_int_equal(imprint.size(), ReplacementKey::IMPRINT_LEN);

    /* A forward reference from A to B alone is not an equivalence binding. */
    std::vector<ReplacementRawPtr> subs;
    subs.push_back(make_replacement_key({&pubB}, false));
    auto sig = make_direct_sig(global_ctx, secA, pubA, 1780000100, std::move(subs));
    pubA.add_sig(sig, UserID::None);
    assert_true(pubA.refresh_data(global_ctx));
    assert_true(pubA.replacement_key_refers_to(pubB));
    assert_false(pubA.replacement_key_bound(pubB, global_ctx.time()));
    assert_false(pubB.replacement_key_bound(pubA, global_ctx.time()));

    /* A matching backward reference on B forms an Identity Equivalence Binding. */
    subs.clear();
    subs.push_back(make_replacement_key({&pubA}, true));
    sig = make_direct_sig(global_ctx, secB, pubB, 1780000100, std::move(subs));
    pubB.add_sig(sig, UserID::None);
    assert_true(pubB.refresh_data(global_ctx));
    assert_true(pubB.replacement_key_refers_to(pubA));
    assert_true(pubA.replacement_key_bound(pubB, global_ctx.time()));
    assert_true(pubB.replacement_key_bound(pubA, global_ctx.time()));

    /* Backward references may list multiple deprecated keys; the binding is
     * checked per pair (section 5.1). */
    subs.clear();
    subs.push_back(make_replacement_key({&pubA, &pubC}, true));
    sig = make_direct_sig(global_ctx, secB, pubB, 1780000200, std::move(subs));
    pubB.add_sig(sig, UserID::None);
    assert_true(pubB.refresh_data(global_ctx));
    assert_true(pubB.replacement_key_refers_to(pubA));
    assert_true(pubB.replacement_key_refers_to(pubC));
    assert_true(pubA.replacement_key_bound(pubB, global_ctx.time()));
    assert_false(pubC.replacement_key_bound(pubB, global_ctx.time()));

    /* Adding the matching forward reference for C binds C as well, without
     * affecting the A-B binding. */
    subs.clear();
    subs.push_back(make_replacement_key({&pubB}, false));
    sig = make_direct_sig(global_ctx, secC, pubC, 1780000100, std::move(subs));
    pubC.add_sig(sig, UserID::None);
    assert_true(pubC.refresh_data(global_ctx));
    assert_true(pubC.replacement_key_bound(pubB, global_ctx.time()));
    assert_true(pubA.replacement_key_bound(pubB, global_ctx.time()));

    /* Resolve targets against a keyring, verifying the imprint and preserving
     * the target order. */
    rnp::KeyStore ring(global_ctx);
    assert_non_null(ring.add_key(pubA));
    assert_non_null(ring.add_key(pubB));
    assert_non_null(ring.add_key(pubC));
    auto *storedB = ring.get_key(pubB.fp());
    assert_non_null(storedB);
    auto resolved = rnp::resolve_replacement_keys(ring, *storedB);
    assert_int_equal(resolved.size(), 2);
    assert_true(resolved[0] == ring.get_key(pubA.fp()));
    assert_true(resolved[1] == ring.get_key(pubC.fp()));

    /* Inverting a direction leaves two references of the same kind and no
     * binding. */
    subs.clear();
    subs.push_back(make_replacement_key({&pubB}, true));
    sig = make_direct_sig(global_ctx, secA, pubA, 1780000300, std::move(subs));
    pubA.add_sig(sig, UserID::None);
    assert_true(pubA.refresh_data(global_ctx));
    assert_true(pubA.replacement_key_refers_to(pubB));
    assert_true(pubB.replacement_key_refers_to(pubA));
    assert_false(pubA.replacement_key_bound(pubB, global_ctx.time()));
    assert_false(pubB.replacement_key_bound(pubA, global_ctx.time()));

    /* A target whose fingerprint matches but whose imprint does not must not
     * resolve. */
    rnp::Key secD;
    rnp::Key pubD;
    assert_true(generate_eddsa_key(global_ctx, "D <d@example>", secD, pubD));
    clock.set(1780000700);
    ReplacementKey::Target bogus;
    bogus.version = static_cast<uint8_t>(pubB.version());
    bogus.fingerprint = pubB.fp().vec();
    bogus.imprint = std::vector<uint8_t>(ReplacementKey::IMPRINT_LEN, 0xAA);
    std::unique_ptr<ReplacementKey> rkD(new ReplacementKey(true, false));
    rkD->set_targets({bogus});
    subs.clear();
    subs.push_back(std::move(rkD));
    sig = make_direct_sig(global_ctx, secD, pubD, 1780000600, std::move(subs));
    pubD.add_sig(sig, UserID::None);
    assert_true(pubD.refresh_data(global_ctx));
    assert_false(pubD.replacement_key_refers_to(pubB));
    assert_non_null(ring.add_key(pubD));
    assert_true(rnp::resolve_replacement_keys(ring, *ring.get_key(pubD.fp())).empty());
}

TEST_F(rnp_tests, replacement_key_binding_signature_expiry)
{
    ScopedContextTime clock(global_ctx, 1780000000);
    rnp::Key          secA;
    rnp::Key          pubA;
    rnp::Key          secB;
    rnp::Key          pubB;
    assert_true(generate_eddsa_key(global_ctx, "A <a@example>", secA, pubA));
    assert_true(generate_eddsa_key(global_ctx, "B <b@example>", secB, pubB));
    clock.set(1780001000);

    /* A superseded revocation carrying the forward reference, with a signature
     * expiration of one second. Revocation signature expiration is ignored by
     * rnp's ordinary validation (validate_sig sets ignore_sig_expiry for
     * revocations), so this expired revocation still supplies the current
     * Replacement Key subpacket (section 4.2). However, section 5.1
     * explicitly invalidates the equivalence binding "if either signature
     * that forms the equivalence binding has expired", so the binding check
     * rejects the pair at the current time. */
    std::vector<ReplacementRawPtr> subs;
    subs.push_back(make_replacement_key({&pubB}, false));
    auto rev = make_revocation_sig(
      global_ctx, secA, pubA, 1780000100, PGP_REVOCATION_SUPERSEDED, std::move(subs), 1);
    pubA.add_sig(rev, UserID::None);
    assert_true(pubA.refresh_data(global_ctx));
    subs.clear();
    subs.push_back(make_replacement_key({&pubA}, true));
    auto sig = make_direct_sig(global_ctx, secB, pubB, 1780000100, std::move(subs));
    pubB.add_sig(sig, UserID::None);
    assert_true(pubB.refresh_data(global_ctx));
    assert_non_null(pubA.current_replacement_key());
    assert_true(pubA.replacement_key_refers_to(pubB));
    assert_false(pubA.replacement_key_bound(pubB, global_ctx.time()));
    assert_false(pubB.replacement_key_bound(pubA, global_ctx.time()));
    /* Without a time, the explicit signature-expiration check is skipped. */
    assert_true(pubA.replacement_key_bound(pubB));
}

TEST_F(rnp_tests, replacement_key_ffi_unknown_targets)
{
    ScopedContextTime clock(global_ctx, 1780000000);
    rnp::Key          secA;
    rnp::Key          pubA;
    rnp::Key          secB;
    rnp::Key          pubB;
    rnp::Key          secC;
    rnp::Key          pubC;
    assert_true(generate_eddsa_key(global_ctx, "A <a@example>", secA, pubA));
    assert_true(generate_eddsa_key(global_ctx, "B <b@example>", secB, pubB));
    assert_true(generate_eddsa_key(global_ctx, "C <c@example>", secC, pubC));
    clock.set(1780000500);

    /* A has a backward RKSP with an unknown-version record and a valid one. */
    ReplacementTarget unknown;
    unknown.version = 7;
    unknown.fingerprint.assign(20, 0xAA);
    unknown.imprint.assign(ReplacementKey::IMPRINT_LEN, 0xAA);
    ReplacementTarget validB;
    validB.version = static_cast<uint8_t>(pubB.version());
    validB.fingerprint = pubB.fp().vec();
    validB.imprint = rnp::replacement_key_imprint(pubB);
    std::unique_ptr<ReplacementKey> rkA(new ReplacementKey(true, false));
    rkA->set_raw_class(ReplacementKey::FLAG_BACKWARD_REFERENCES);
    rkA->set_targets({unknown, validB});
    std::vector<ReplacementRawPtr> subs;
    subs.push_back(std::move(rkA));
    auto sig = make_direct_sig(global_ctx, secA, pubA, 1780000100, std::move(subs));
    pubA.add_sig(sig, UserID::None);
    assert_true(pubA.refresh_data(global_ctx));
    const auto *ark = pubA.current_replacement_key();
    assert_non_null(ark);
    assert_int_equal(ark->targets().size(), 2);
    assert_false(ark->targets()[0].understood());
    assert_true(ark->targets()[1].understood());

    /* B forward-references A, forming a binding with A's understood target. */
    subs.clear();
    subs.push_back(make_replacement_key({&pubA}, false));
    sig = make_direct_sig(global_ctx, secB, pubB, 1780000100, std::move(subs));
    pubB.add_sig(sig, UserID::None);
    assert_true(pubB.refresh_data(global_ctx));

    /* C carries a malformed Replacement Key subpacket. */
    subs.clear();
    subs.push_back(make_raw_replacement_key({0x00}));
    assert_non_null(subs.back());
    sig = make_direct_sig(global_ctx, secC, pubC, 1780000100, std::move(subs));
    pubC.add_sig(sig, UserID::None);
    assert_true(pubC.refresh_data(global_ctx));

    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_non_null(ffi->pubring->add_key(pubA));
    assert_non_null(ffi->pubring->add_key(pubB));
    assert_non_null(ffi->pubring->add_key(pubC));
    rnp_key_handle_t keyA = locate_key_by_fp(ffi, pubA);
    rnp_key_handle_t keyB = locate_key_by_fp(ffi, pubB);
    rnp_key_handle_t keyC = locate_key_by_fp(ffi, pubC);
    assert_non_null(keyA);
    assert_non_null(keyB);
    assert_non_null(keyC);

    bool   backward = false;
    size_t count = 0;
    assert_rnp_success(rnp_key_get_replacement_key_count(keyA, &backward, &count));
    assert_true(backward);
    assert_int_equal(count, 1);
    char *fprint = NULL;
    assert_rnp_success(rnp_key_get_replacement_key_at(keyA, 0, &fprint));
    auto fpB = rnp::bin_to_hex(pubB.fp().data(), pubB.fp().size());
    assert_string_equal(fprint, fpB.c_str());
    rnp_buffer_destroy(fprint);
    fprint = NULL;
    assert_rnp_failure(rnp_key_get_replacement_key_at(keyA, 1, &fprint));
    assert_null(fprint);

    bool result = false;
    assert_rnp_success(rnp_key_matches_replacement_target(keyA, keyB, &result));
    assert_true(result);
    result = false;
    assert_rnp_success(rnp_key_is_identity_equivalent(keyA, keyB, &result));
    assert_true(result);

    /* Resolution skips the unknown-version record and preserves order. */
    auto resolved = rnp::resolve_replacement_keys(*ffi->pubring, *keyA->pub);
    assert_int_equal(resolved.size(), 1);
    assert_true(resolved[0]->fp() == pubB.fp());

    /* The malformed-only key reports no targets. */
    assert_rnp_success(rnp_key_get_replacement_key_count(keyC, &backward, &count));
    assert_false(backward);
    assert_int_equal(count, 0);
    fprint = NULL;
    assert_rnp_failure(rnp_key_get_replacement_key_at(keyC, 0, &fprint));
    assert_null(fprint);

    rnp_key_handle_destroy(keyA);
    rnp_key_handle_destroy(keyB);
    rnp_key_handle_destroy(keyC);
    rnp_ffi_destroy(ffi);
}

TEST_F(rnp_tests, replacement_key_ffi)
{
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));

    /* A key without a Replacement Key subpacket reports zero targets. */
    assert_true(import_pub_keys(ffi, "data/test_key_edge_cases/alice-3-uids.pgp"));
    rnp_key_handle_t key = NULL;
    assert_rnp_success(rnp_locate_key(ffi, "userid", "Alice <alice@rnp>", &key));
    assert_non_null(key);
    bool   backward = true;
    size_t count = 1;
    assert_rnp_success(rnp_key_get_replacement_key_count(key, &backward, &count));
    assert_false(backward);
    assert_int_equal(count, 0);
    assert_rnp_success(rnp_key_get_replacement_key_count(key, NULL, &count));
    assert_int_equal(count, 0);
    char  fbuf[1] = {0};
    char *fprint = fbuf;
    assert_rnp_failure(rnp_key_get_replacement_key_at(key, 0, &fprint));
    assert_null(fprint);
    bool result = true;
    assert_rnp_success(rnp_key_matches_replacement_target(key, key, &result));
    assert_false(result);
    assert_rnp_success(rnp_key_is_identity_equivalent(key, key, &result));
    assert_false(result);

    /* A non-primary (subkey) handle reports no Replacement Key targets. */
    rnp_key_handle_t sub = NULL;
    assert_rnp_success(rnp_key_get_subkey_at(key, 0, &sub));
    assert_non_null(sub);
    bool   subbackward = true;
    size_t subcount = 1;
    assert_rnp_success(rnp_key_get_replacement_key_count(sub, &subbackward, &subcount));
    assert_false(subbackward);
    assert_int_equal(subcount, 0);
    fprint = NULL;
    assert_rnp_failure(rnp_key_get_replacement_key_at(sub, 0, &fprint));
    assert_null(fprint);
    result = true;
    assert_rnp_success(rnp_key_matches_replacement_target(key, sub, &result));
    assert_false(result);
    result = true;
    assert_rnp_success(rnp_key_matches_replacement_target(sub, key, &result));
    assert_false(result);
    result = true;
    assert_rnp_success(rnp_key_is_identity_equivalent(key, sub, &result));
    assert_false(result);
    result = true;
    assert_rnp_success(rnp_key_is_identity_equivalent(sub, key, &result));
    assert_false(result);
    rnp_key_handle_destroy(sub);

    /* Error handling. */
    assert_rnp_failure(rnp_key_get_replacement_key_count(NULL, &backward, &count));
    assert_rnp_failure(rnp_key_get_replacement_key_count(key, &backward, NULL));
    assert_rnp_failure(rnp_key_get_replacement_key_at(NULL, 0, &fprint));
    assert_rnp_failure(rnp_key_get_replacement_key_at(key, 0, NULL));
    assert_rnp_failure(rnp_key_matches_replacement_target(NULL, key, &result));
    assert_rnp_failure(rnp_key_matches_replacement_target(key, NULL, &result));
    assert_rnp_failure(rnp_key_matches_replacement_target(key, key, NULL));
    assert_rnp_failure(rnp_key_is_identity_equivalent(NULL, key, &result));
    assert_rnp_failure(rnp_key_is_identity_equivalent(key, NULL, &result));
    assert_rnp_failure(rnp_key_is_identity_equivalent(key, key, NULL));
    rnp_key_handle_t bogus = bogus_key_handle(ffi);
    assert_non_null(bogus);
    assert_rnp_failure(rnp_key_get_replacement_key_count(bogus, &backward, &count));
    assert_rnp_failure(rnp_key_is_identity_equivalent(bogus, key, &result));
    rnp_key_handle_destroy(bogus);
    rnp_key_handle_destroy(key);

#if defined(ENABLE_CRYPTO_REFRESH)
    /* Draft appendix E.1 over the FFI. */
    assert_true(
      import_pub_keys(ffi, "data/replacementkey/draft-ietf-openpgp-replacementkey-09-e1.asc"));
    rnp_key_handle_t dep = NULL;
    rnp_key_handle_t rep = NULL;
    assert_rnp_success(
      rnp_locate_key(ffi, "fingerprint", "0f0bfb42b3b08bece556fffcc181c053de849bf2", &dep));
    assert_rnp_success(
      rnp_locate_key(ffi,
                     "fingerprint",
                     "cb186c4f0609a697e4d52dfa6c722b0c1f1e27c18a56708f6525ec27bad9acc9",
                     &rep));
    assert_non_null(dep);
    assert_non_null(rep);

    assert_rnp_success(rnp_key_get_replacement_key_count(dep, &backward, &count));
    assert_false(backward);
    assert_int_equal(count, 1);
    assert_rnp_success(rnp_key_get_replacement_key_at(dep, 0, &fprint));
    assert_string_equal(fprint,
                        "CB186C4F0609A697E4D52DFA6C722B0C1F1E27C18A56708F6525EC27BAD9ACC9");
    rnp_buffer_destroy(fprint);
    fprint = NULL;
    assert_rnp_failure(rnp_key_get_replacement_key_at(dep, 1, &fprint));

    assert_rnp_success(rnp_key_get_replacement_key_count(rep, &backward, &count));
    assert_true(backward);
    assert_int_equal(count, 1);
    assert_rnp_success(rnp_key_get_replacement_key_at(rep, 0, &fprint));
    assert_string_equal(fprint, "0F0BFB42B3B08BECE556FFFCC181C053DE849BF2");
    rnp_buffer_destroy(fprint);
    fprint = NULL;

    assert_rnp_success(rnp_key_matches_replacement_target(dep, rep, &result));
    assert_true(result);
    assert_rnp_success(rnp_key_matches_replacement_target(rep, dep, &result));
    assert_true(result);
    assert_rnp_success(rnp_key_matches_replacement_target(dep, dep, &result));
    assert_false(result);
    assert_rnp_success(rnp_key_is_identity_equivalent(dep, rep, &result));
    assert_true(result);
    assert_rnp_success(rnp_key_is_identity_equivalent(rep, dep, &result));
    assert_true(result);
    assert_rnp_success(rnp_key_is_identity_equivalent(dep, dep, &result));
    assert_false(result);
    rnp_key_handle_destroy(dep);
    rnp_key_handle_destroy(rep);

    /* Draft appendix E.2 over the FFI. */
    assert_true(
      import_pub_keys(ffi, "data/replacementkey/draft-ietf-openpgp-replacementkey-09-e2.asc"));
    rnp_key_handle_t alice = NULL;
    rnp_key_handle_t bob = NULL;
    rnp_key_handle_t david = NULL;
    assert_rnp_success(
      rnp_locate_key(ffi, "fingerprint", "eb85bb5fa33a75e15e944e63f231550c4f47e38e", &alice));
    assert_rnp_success(
      rnp_locate_key(ffi, "fingerprint", "d1a66e1a23b182c9980f788cfbfcc82a015e7330", &bob));
    assert_rnp_success(
      rnp_locate_key(ffi,
                     "fingerprint",
                     "4199d9eaa6682a78d5a534f62bf76222a54e4debc785dbe6a6c5b34586026fe2",
                     &david));
    assert_non_null(alice);
    assert_non_null(bob);
    assert_non_null(david);

    assert_rnp_success(rnp_key_get_replacement_key_count(david, &backward, &count));
    assert_true(backward);
    assert_int_equal(count, 2);
    assert_rnp_success(rnp_key_get_replacement_key_at(david, 0, &fprint));
    assert_string_equal(fprint, "EB85BB5FA33A75E15E944E63F231550C4F47E38E");
    rnp_buffer_destroy(fprint);
    fprint = NULL;
    assert_rnp_success(rnp_key_get_replacement_key_at(david, 1, &fprint));
    assert_string_equal(fprint, "D1A66E1A23B182C9980F788CFBFCC82A015E7330");
    rnp_buffer_destroy(fprint);
    fprint = NULL;

    assert_rnp_success(rnp_key_matches_replacement_target(alice, david, &result));
    assert_true(result);
    assert_rnp_success(rnp_key_matches_replacement_target(bob, david, &result));
    assert_true(result);
    assert_rnp_success(rnp_key_matches_replacement_target(david, alice, &result));
    assert_true(result);
    assert_rnp_success(rnp_key_matches_replacement_target(david, bob, &result));
    assert_true(result);
    assert_rnp_success(rnp_key_matches_replacement_target(alice, bob, &result));
    assert_false(result);
    assert_rnp_success(rnp_key_is_identity_equivalent(alice, david, &result));
    assert_true(result);
    assert_rnp_success(rnp_key_is_identity_equivalent(bob, david, &result));
    assert_true(result);
    assert_rnp_success(rnp_key_is_identity_equivalent(alice, bob, &result));
    assert_false(result);
    rnp_key_handle_destroy(alice);
    rnp_key_handle_destroy(bob);
    rnp_key_handle_destroy(david);
#endif

    rnp_ffi_destroy(ffi);
}
