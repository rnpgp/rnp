/* Fuzz target for the key update/merge path: the fuzz input is imported
 * twice into the same FFI, so the second import hits the key-update and
 * signature-merge logic for every key whose keyid matches the first.
 * Import flags (base64, skip-signature-checks) come from the last byte. */
#include <rnp/rnp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 16 || size > 100000) {
        return 0;
    }
    /* last byte selects import flags; body is the keyring */
    size_t     body_len = size - 1;
    uint8_t    sel = data[size - 1];
    uint32_t   flags_a = RNP_LOAD_SAVE_PUBLIC_KEYS | RNP_LOAD_SAVE_SECRET_KEYS;
    uint32_t   flags_b = flags_a;
    if (sel & 1) {
        flags_a |= RNP_LOAD_SAVE_BASE64;
    }
    if (sel & 2) {
        flags_b |= RNP_LOAD_SAVE_BASE64;
    }
    if (sel & 4) {
        flags_b |= RNP_LOAD_SAVE_PERMISSIVE;
    }
    if (sel & 8) {
        flags_a |= RNP_LOAD_SAVE_SINGLE;
    }

    rnp_ffi_t   ffi = NULL;
    rnp_input_t input = NULL;
    char *      results = NULL;

    if (rnp_ffi_create(&ffi, "GPG", "GPG")) {
        return 0;
    }
    rnp_ffi_set_log_fd(ffi, -1);

    /* first import: seeds the key store */
    if (rnp_input_from_memory(&input, data, body_len, false)) {
        rnp_ffi_destroy(ffi);
        return 0;
    }
    (void) rnp_import_keys(ffi, input, flags_a, &results);
    rnp_buffer_destroy(results);
    results = NULL;
    rnp_input_destroy(input);

    /* second import of the same blob: triggers key update / signature
     * merge logic for matching keyids */
    if (rnp_input_from_memory(&input, data, body_len, false)) {
        rnp_ffi_destroy(ffi);
        return 0;
    }
    (void) rnp_import_keys(ffi, input, flags_b, &results);
    rnp_buffer_destroy(results);
    results = NULL;
    rnp_input_destroy(input);

    /* a truncated re-import: exercises partial-key merge failure paths */
    if (body_len > 24) {
        if (!rnp_input_from_memory(&input, data, body_len - (body_len / 8), false)) {
            (void) rnp_import_keys(ffi, input, flags_b, &results);
            rnp_buffer_destroy(results);
            rnp_input_destroy(input);
        }
    }
    rnp_ffi_destroy(ffi);
    return 0;
}
