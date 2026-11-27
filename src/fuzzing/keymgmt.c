/* Fuzz target for secret-key management entry points: unlock, unprotect,
 * lock, protection modification and revocation export, mirroring the
 * decryption/key-merge harness families used by OSS-Fuzz. */
#include <rnp/rnp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static const char *pass_provider_data;

static bool
pass_provider(rnp_ffi_t        ffi,
              void *           app_ctx,
              rnp_key_handle_t key,
              const char *     keyid,
              char *           password,
              size_t           password_len)
{
    const char *pass = (const char *) app_ctx;
    if (!pass || !strlen(pass) || strlen(pass) >= password_len) {
        return false;
    }
    strcpy(password, pass);
    return true;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 32 || size > 100000) {
        return 0;
    }
    rnp_ffi_t   ffi = NULL;
    rnp_input_t input = NULL;
    char *      results = NULL;

    /* split: last byte selects the passphrase index, first 16 bytes seed it */
    size_t             body_len = size - 1;
    uint8_t            sel = data[size - 1];
    static const char *passes[] = {"", "a", "password", "\x01\x02\x03"};
    const char *       pass = passes[sel % 4];
    char               passtab[17];
    for (int i = 0; i < 16; i++) {
        passtab[i] = (char) (data[i] ^ 0x41);
    }
    passtab[16] = '\0';

    if (rnp_ffi_create(&ffi, "GPG", "GPG")) {
        return 0;
    }
    rnp_ffi_set_pass_provider(ffi, pass_provider, (void *) pass);

    if (rnp_input_from_memory(&input, data, body_len, false)) {
        rnp_ffi_destroy(ffi);
        return 0;
    }
    (void) rnp_import_keys(ffi,
                           input,
                           RNP_LOAD_SAVE_PUBLIC_KEYS | RNP_LOAD_SAVE_SECRET_KEYS |
                             RNP_LOAD_SAVE_BASE64,
                           &results);
    rnp_buffer_destroy(results);
    rnp_input_destroy(input);

    rnp_identifier_iterator_t it = NULL;
    if (rnp_identifier_iterator_create(ffi, &it, "fingerprint")) {
        rnp_ffi_destroy(ffi);
        return 0;
    }
    const char *ident = NULL;
    while (!rnp_identifier_iterator_next(it, &ident) && ident) {
        rnp_key_handle_t key = NULL;
        if (rnp_locate_key(ffi, "fingerprint", ident, &key) || !key) {
            continue;
        }
        bool is_protected = false, have_secret = false;
        if (!rnp_key_have_secret(key, &have_secret) && have_secret) {
            (void) rnp_key_is_protected(key, &is_protected);
            if (is_protected) {
                (void) rnp_key_unlock(key, pass);
                (void) rnp_key_lock(key);
                (void) rnp_key_unprotect(key, passtab);
                rnp_protection_params_t pparams;
                memset(&pparams, 0, sizeof(pparams));
                pparams.s2k_type = "Iterated and salted";
                pparams.cipher = "AES-256";
                pparams.hash = "SHA256";
                pparams.iterations = 4096u + ((unsigned) sel << 8);
                (void) rnp_key_protect_ex(key, pass, &pparams);
                (void) rnp_key_unlock(key, passtab);
                (void) rnp_key_lock(key);
                (void) rnp_key_unlock(key, pass);
            }
            rnp_output_t revout = NULL;
            if (!rnp_output_to_memory(&revout, 0)) {
                (void) rnp_key_export_revocation(key,
                                                 revout,
                                                 RNP_KEY_EXPORT_ARMORED,
                                                 "SHA256",
                                                 "Superseded",
                                                 "fuzzed revocation");
                rnp_output_destroy(revout);
            }
        }
        rnp_key_handle_destroy(key);
    }
    rnp_identifier_iterator_destroy(it);
    rnp_ffi_destroy(ffi);
    return 0;
}
