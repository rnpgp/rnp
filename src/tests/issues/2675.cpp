#include "../rnp_tests.h"
#include "../support.h"
#include "librepgp/stream-ctx.h"
#include "key.hpp"
#include "ffi-priv-types.h"
#include "librepgp/stream-common.h"
#include "librepgp/stream-packet.h"

/* Issue #2675: Thunderbird froze for about 15 seconds on opening an encrypted mail.
 *
 * A hidden (or anonymous) recipient makes the decryption key provider walk the secret key
 * ring, and every returned key is unlocked by the caller, i.e. costs an S2K derivation.
 * Since b285fb48 the walk was restarted for each hidden PKESK, so a message with several
 * hidden recipients multiplied the cost of a single walk by their number.
 *
 * The number of keys tried for the hidden recipients is now bounded for the whole
 * decryption operation (MAX_HIDDEN_TOTAL_TRIES) instead of a single PKESK. The first PKESK
 * still gets the complete walk, and the next ones restart it while the budget lasts, so a
 * hidden recipient is still found wherever it is put in the message.
 */

/* Secret keys are protected with a password, so each try needs an S2K derivation */
static const char *SECRING = "data/keyrings/1/secring.gpg";
/* RSA key which is not in SECRING, so the encrypted message cannot be decrypted */
static const char *UNKNOWN_PUB = "data/test_stream_key_load/rsa-rsa-pub.asc";

/* Count the password requests, i.e. the secret key unlock attempts */
static bool
counting_password_provider(rnp_ffi_t        ffi,
                           void *           app_ctx,
                           rnp_key_handle_t key,
                           const char *     pgp_context,
                           char *           buf,
                           size_t           buf_len)
{
    (*(size_t *) app_ctx)++;
    /* the wrong password: no key is ever unlocked */
    return ffi_string_password_provider(ffi, (void *) "wrong", key, pgp_context, buf, buf_len);
}

/* v3 PKESK with the all-zero Key ID of a hidden recipient (RFC 9580 §5.1.8), encrypted
 * for an RSA key like the ones of SECRING. The packet is well-formed, but its material is
 * a random-looking 1024-bit MPI, so it never decrypts to a session key. */
static void
hidden_recipient_pkesk(std::vector<uint8_t> &pkt)
{
    pgp_pk_sesskey_t pkesk{};
    pkesk.version = PGP_PKSK_V3;
    pkesk.key_id = pgp::KeyID{};
    pkesk.alg = PGP_PKA_RSA;
    pkesk.material_buf.push_back(0x04); /* 1024 bits */
    pkesk.material_buf.push_back(0x00);
    for (size_t i = 0; i < 128; i++) {
        pkesk.material_buf.push_back(0x80 | (uint8_t)(i * 7));
    }

    pgp_dest_t dst{};
    assert_rnp_success(init_mem_dest(&dst, NULL, 0));
    pkesk.write(dst);
    auto *mem = static_cast<uint8_t *>(mem_dest_get_memory(&dst));
    assert_non_null(mem);
    pkt.assign(mem, mem + dst.writeb);
    dst_close(&dst, true);
}

/* Message encrypted for a key which is not loaded during the decryption */
static void
encrypted_message(std::vector<uint8_t> &msg)
{
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_true(import_pub_keys(ffi, UNKNOWN_PUB));
    rnp_key_handle_t recipient = NULL;
    assert_rnp_success(rnp_locate_key(ffi, "userid", "rsa-rsa", &recipient));
    assert_non_null(recipient);

    const char *plaintext = "Data, encrypted for a key which is not loaded on decryption.";
    rnp_input_t input = NULL;
    assert_rnp_success(
      rnp_input_from_memory(&input, (const uint8_t *) plaintext, strlen(plaintext), false));
    rnp_output_t output = NULL;
    assert_rnp_success(rnp_output_to_memory(&output, 0));
    rnp_op_encrypt_t op = NULL;
    assert_rnp_success(rnp_op_encrypt_create(&op, ffi, input, output));
    assert_rnp_success(rnp_op_encrypt_add_recipient(op, recipient));
    assert_rnp_success(rnp_op_encrypt_execute(op));

    uint8_t *buf = NULL;
    size_t   len = 0;
    assert_rnp_success(rnp_output_memory_get_buf(output, &buf, &len, false));
    assert_non_null(buf);
    msg.assign(buf, buf + len);

    rnp_op_encrypt_destroy(op);
    rnp_input_destroy(input);
    rnp_output_destroy(output);
    rnp_key_handle_destroy(recipient);
    rnp_ffi_destroy(ffi);
}

/* Message with 'hidden' hidden recipients, followed by one recipient we have no key for */
static void
message_with_hidden_recipients(size_t hidden, std::vector<uint8_t> &msg)
{
    std::vector<uint8_t> pkesk;
    hidden_recipient_pkesk(pkesk);
    for (size_t i = 0; i < hidden; i++) {
        msg.insert(msg.end(), pkesk.begin(), pkesk.end());
    }
    std::vector<uint8_t> tail;
    encrypted_message(tail);
    msg.insert(msg.end(), tail.begin(), tail.end());
}

/* Try to decrypt the message, allowing the hidden recipients, and count the secret keys
 * which were tried for them, i.e. the number of S2K derivations. */
static void
try_decrypt(const std::vector<uint8_t> &msg, size_t &unlocks)
{
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_true(import_sec_keys(ffi, SECRING));

    unlocks = 0;
    assert_rnp_success(rnp_ffi_set_pass_provider(ffi, counting_password_provider, &unlocks));

    rnp_input_t input = NULL;
    assert_rnp_success(rnp_input_from_memory(&input, msg.data(), msg.size(), false));
    rnp_output_t output = NULL;
    assert_rnp_success(rnp_output_to_null(&output));
    rnp_op_verify_t verify = NULL;
    assert_rnp_success(rnp_op_verify_create(&verify, ffi, input, output));
    assert_rnp_success(rnp_op_verify_set_flags(verify, RNP_VERIFY_ALLOW_HIDDEN_RECIPIENT));
    /* we have none of the keys, so decryption must fail */
    assert_rnp_failure(rnp_op_verify_execute(verify));

    rnp_op_verify_destroy(verify);
    rnp_input_destroy(input);
    rnp_output_destroy(output);
    rnp_ffi_destroy(ffi);
}

TEST_F(rnp_tests, test_ffi_decrypt_hidden_recipients_bounded)
{
    /* With a single hidden recipient the whole secret key ring is walked once */
    std::vector<uint8_t> msg;
    message_with_hidden_recipients(1, msg);
    size_t once = 0;
    try_decrypt(msg, once);
    assert_true(once > 0);

    /* The walk must not be repeated for each of the many hidden recipients, otherwise
     * every PKESK costs an S2K derivation per secret key of the ring. */
    const size_t hidden = 100;
    msg.clear();
    message_with_hidden_recipients(hidden, msg);
    size_t tries = 0;
    try_decrypt(msg, tries);
    assert_true(tries <= MAX_HIDDEN_TOTAL_TRIES);
    assert_true(tries < once * hidden);

    /* Later PKESKs still restart the walk while the budget lasts, so a hidden recipient is
     * not skipped only because it is not the first one. */
    assert_true(tries > once);
}
