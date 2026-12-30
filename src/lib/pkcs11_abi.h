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

/* Minimal PKCS#11 (Cryptoki) type definitions shared by the library loader and
 * the in-tree test module. They must have the same C++ type identity in both
 * translation units so that the entry points looked up dynamically have the
 * expected function types under UndefinedBehaviorSanitizer. */

#ifndef RNP_PKCS11_ABI_H_
#define RNP_PKCS11_ABI_H_

typedef unsigned char ck_byte;
typedef unsigned long ck_ulong;
typedef ck_ulong      ck_rv;
typedef ck_ulong      ck_flags;
typedef ck_ulong      ck_slot_id;
typedef ck_ulong      ck_session_handle;
typedef ck_ulong      ck_object_handle;
typedef ck_ulong      ck_mechanism_type;
typedef ck_ulong      ck_attribute_type;
typedef ck_ulong      ck_user_type;
typedef void *        ck_void_ptr;

struct ck_version {
    ck_byte major;
    ck_byte minor;
};

struct ck_mechanism {
    ck_mechanism_type mechanism;
    ck_void_ptr       pParameter;
    ck_ulong          ulParameterLen;
};

struct ck_attribute {
    ck_attribute_type type;
    ck_void_ptr       pValue;
    ck_ulong          ulValueLen;
};

struct ck_ecdh1_derive_params {
    ck_ulong kdf;
    ck_ulong ul_shared_data_len;
    ck_byte *p_shared_data;
    ck_ulong ul_public_data_len;
    ck_byte *p_public_data;
};

struct ck_eddsa_params {
    ck_byte  ph_flag;
    ck_ulong context_data_len;
    ck_byte *context_data;
};

struct ck_token_info {
    char       label[32];
    char       manufacturer_id[32];
    char       model[16];
    char       serial_number[16];
    ck_flags   flags;
    ck_ulong   ul_max_session_count;
    ck_ulong   ul_session_count;
    ck_ulong   ul_max_rw_session_count;
    ck_ulong   ul_rw_session_count;
    ck_ulong   ul_max_pin_len;
    ck_ulong   ul_min_pin_len;
    ck_ulong   ul_total_public_memory;
    ck_ulong   ul_free_public_memory;
    ck_ulong   ul_total_private_memory;
    ck_ulong   ul_free_private_memory;
    ck_version hardware_version;
    ck_version firmware_version;
    char       utc_time[16];
};

/* PKCS#11 function list. The v2.40 CK_FUNCTION_LIST ends after 68 function
 * pointers; v3.0 extends it to 92 and v3.2 to 104. Modules report their
 * structure version in `version`, so only slots present in the returned
 * version are dereferenced (see g_fn_count). */
struct ck_function_list {
    ck_version  version;
    ck_void_ptr fn[104];
};

struct ck_interface {
    const char *p_interface_name;
    ck_void_ptr p_function_list;
    ck_flags    flags;
};

#endif /* RNP_PKCS11_ABI_H_ */
