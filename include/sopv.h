/* -*- mode: c; fill-column: 60; -*- */
/* SPDX-License-Identifier: CC0-1.0 */
/* Vendored from the draft-dkg-openpgp-stateless-cli-16 sopv.h (equivalent to
 * Appendix B); local edits: reworded a FIXME note, normalized the sop_ctx_new
 * prototype, added extern "C" guards for C++ consumers, and added the sopv
 * 1.2 validate-userid declarations.  The published 1.2 header omits a setter
 * for the certificates to validate (the CLI's standard-input CERTS), so
 * sop_op_validate_userid_add_certs is provided for that purpose. */
#ifndef __SOPV_H__
#define __SOPV_H__

#include <stdlib.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include <limits.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
  C API for Stateless OpenPGP Verification-only Subset
  https://datatracker.ietf.org/doc/draft-dkg-openpgp-stateless-cli/
*/

/* Depends on C99 */


/* statically-defined, non-opaque definitions */

typedef enum {
  SOP_OK = 0,
  SOP_INTERNAL_ERROR = 1, /* Not part of sop CLI */
  SOP_INVALID_ARG = 2, /* Not part of sop CLI */
  SOP_NO_SIGNATURE = 3,
  SOP_OPERATION_ALREADY_EXECUTED = 4, /* Not part of sop CLI */
  SOP_UNSUPPORTED_ASYMMETRIC_ALGO = 13,
  SOP_CERT_CANNOT_ENCRYPT = 17,
  SOP_MISSING_ARG = 19,
  SOP_INCOMPLETE_VERIFICATION = 23,
  SOP_CANNOT_DECRYPT = 29,
  SOP_PASSWORD_NOT_HUMAN_READABLE = 31,
  SOP_UNSUPPORTED_OPTION = 37,
  SOP_BAD_DATA = 41,
  SOP_EXPECTED_TEXT = 53,
  SOP_OUTPUT_EXISTS = 59,
  SOP_MISSING_INPUT = 61,
  SOP_KEY_IS_PROTECTED = 67,
  SOP_UNSUPPORTED_SUBCOMMAND = 69,
  SOP_UNSUPPORTED_SPECIAL_PREFIX = 71,
  SOP_AMBIGUOUS_INPUT = 73,
  SOP_KEY_CANNOT_SIGN = 79,
  SOP_INCOMPATIBLE_OPTIONS = 83,
  SOP_UNSUPPORTED_PROFILE = 89,
  SOP_NO_HARDWARE_KEY_FOUND = 97,
  SOP_HARDWARE_KEY_FAILURE = 101,
  SOP_PRIMARY_KEY_BAD = 103,
  SOP_CERT_USERID_NO_MATCH = 107,
  SOP_KEY_CANNOT_CERTIFY = 109,

  /* ensures a stable size for the enum -- do not use! */
  SOP_MAX_ERR = INT_MAX,
} sop_err;
  

typedef enum {
  SOP_SIGN_AS_BINARY = 0,
  SOP_SIGN_AS_TEXT = 1,

  /* ensures a stable size for the enum -- do not use! */
  SOP_SIGN_AS_MAX = INT_MAX,
} sop_sign_as;


/* timestamps */
/* sop_time represents the number of seconds since the UNIX
 * epoch (1970-01-01T00:00:00Z) in a 64-bit signed integer.
 *
 * OpenPGP wire format timestamps (through RFC 9580 at
 * least) are internally unsigned 32-bit integers, which all
 * fall well within the range of sop_time.
 *
 * Despite sharing similar semantics to the traditional
 * time_t, sop_time doesn't use it explicitly, because on
 * some architectures time_t is a signed 32-bit integer,
 * which will roll over in 2038 and cannot express the range
 * of valid OpenPGP wire format timestamps.
 *
 * We also want sop_time to be able to explicitly represent
 * a "none" value as well as a "now" value without those
 * choices aliasing some legitimate value in the explicitly
 * supported wire format range. */
typedef int64_t sop_time;
#define sop_time_none ((sop_time)(INT64_MIN))
#define sop_time_now ((sop_time)(INT64_MIN+1))


/* Context object
 *
 * Each SOP object is bound back to a context object, and,
 * when used in combination with other SOP objects, all SOP
 * objects should come from the same context.
 *
 * A SOP context object need not be thread-safe; it should
 * probably not be used across multiple threads.  See "Zero
 * global state" in the README file in
 * https://git.kernel.org/pub/scm/linux/kernel/git/kay/libabc.git
 *
 * sopv: 1.0
 */

struct sop_ctx_st;
typedef struct sop_ctx_st sop_ctx;

sop_ctx *sop_ctx_new(void);
void
sop_ctx_free (sop_ctx *sop);

/* Logging: */

typedef enum {
  SOP_LOG_NEVER = 0,
  SOP_LOG_ERROR = 1,
  SOP_LOG_WARNING = 2,
  SOP_LOG_INFO = 3,
  SOP_LOG_DEBUG = 4,

  /* ensures a stable size for the enum -- do not use! */
  SOP_LOG_MAX = INT_MAX,
} sop_log_level;

static inline const char *
sop_log_level_name (sop_log_level log_level) {
#define rep(x) if (log_level == SOP_LOG_ ## x) return #x
  rep(ERROR);
  rep(WARNING);
  rep(INFO);
  rep(DEBUG);
#undef rep
  return "Unknown";
}

/* Handle warnings and other feedback.
 * 
 * A SOP implementation that is capable of producing log
 * messages will invoke the requested function with the log
 * level of the message, and a NULL-terminated UTF-8
 * human-readable string with no trailing whitespace.
 *
 * the "passthrough" pointer is supplied by the library user
 * via sop_set_log_level.
 *
 * sopv: 1.0
 */
typedef void (*sop_log_func) (sop_log_level log_level,
                              void *passthrough, const char *);
sop_err
sop_set_log_function (sop_ctx *sop, sop_log_func func,
                      void *passthrough);
/* Set the logging verbosity.
 *
 * Only log warnings up to max_level. (by default, max_level
 * is SOP_LOG_WARNING, meaning SOP_LOG_INFO and
 * SOP_LOG_DEBUG will be suppressed).
 *
 * sopv: 1.0
 */
sop_err
sop_set_log_level (sop_ctx *sop, sop_log_level max_level);



/* Information about the library: */

/* The name and version of the implementation of the C API
 * (simple NUL-terminated string, no newlines), or NULL if
 * there is an error producing the version.
 *
 * sopv: 1.0
 */
const char *
sop_version (sop_ctx *sop);
/* The name and version of the primary underlying OpenPGP
 * toolkit (or NULL if there is no backend, or if there was
 * an error producing the backend version)
 *
 * sopv: 1.0
 */
const char *
sop_version_backend (sop_ctx *sop);
/* Any arbitrary extended version information other than
 * sop_ctx_version.  Version info should be UTF-8 text,
 * separated by newlines (a NUL-terminated string, no
 * trailing newline).  Can return NULL if there is nothing
 * more to report beyond sop_version.
 *
 * sopv: 1.0
 */
const char *
sop_version_extended (sop_ctx *sop);

/* note: there is nothing comparable to sop version
 * --sop-spec because that should be visible based on the
 * exported symbols in the shared object */


/* CLEARTEXT (and other raw data): */

/* This is a standard buffer for bytestrings produced by
 *  sop.  Users never create this kind of object, but it is
 *  sometimes returned from the library.
 *
 * sopv: 1.0
 */
struct sop_buf_st;
typedef struct sop_buf_st sop_buf;

void
sop_buf_free (sop_buf *buf);
size_t
sop_buf_size (const sop_buf *buf);
const uint8_t *
sop_buf_data (const sop_buf *buf);


/* CERTS objects: This object represents a collection of
 * OpenPGP Certificates (Transferable Public Keys).  It can
 * also hold a copy of a caller-supplied label, which is a
 * NULL-terminated C string.
 *
 * sopv: 1.0
 */
struct sop_certs_st;
typedef struct sop_certs_st sop_certs;

/* data and len indicate the contiguous block of bytes that
 * will be parsed to create the CERTS object.
 *
 * label is a NULL-terminated C string.  It may be NULL.  If
 * label is not NULL, the implementation makes an internal
 * copy of the C string during sop_certs_from_bytes.
 */
sop_err
sop_certs_from_bytes (sop_ctx *sop,
                      const uint8_t *data, size_t len,
                      const char *label,
                      sop_certs **out);
void
sop_certs_free (sop_certs *certs);


/* Retreive a const pointer to the internal copy of the
 * CERTS object's label, or NULL if there is no label for
 * this CERTS object.
 *
 * sopv: 1.1
 */
sop_err
sop_certs_get_label (const sop_certs *certs,
                     const char **out);

/* SIGNATURES objects: This object represents a collection
 * of OpenPGP Signature packets
 *
 * sopv: 1.0
 */
struct sop_sigs_st;
typedef struct sop_sigs_st sop_sigs;

sop_err
sop_sigs_from_bytes (sop_ctx *sop,
                     const uint8_t *data, size_t len,
                     sop_sigs **out);
void
sop_sigs_free (sop_sigs *sigs);



/* VERIFICATIONS (output only, describes valid, verified
 * signatures):
 *
 * sopv: 1.0
 */
struct sop_verifications_st;
typedef struct sop_verifications_st sop_verifications;

void
sop_verifications_free (sop_verifications *verifs);
sop_err
sop_verifications_count (const sop_verifications *verifs,
                         size_t *out);
/* textual representations of verifications, in the form
 * described by VERIFICATIONS in the CLI
 *
 * sopv: 1.0
 */
sop_err
sop_verifications_to_text (const sop_verifications *verifs,
                           sop_buf **out);
/* returns SOP_INTERNAL_ERROR if index is out of bounds. */
sop_err
sop_verifications_get_time (const sop_verifications *verifs,
                            size_t index, sop_time *out);
/* returns SOP_INTERNAL_ERROR if index is out of bounds.  If
 * the signature is neither type 0x00 nor 0x01, this should
 * probably not be considered a valid, verified signature.
 *
 * sopv: 1.1
 */
sop_err
sop_verifications_get_mode (const sop_verifications *verifs,
                            size_t index, sop_sign_as *out);

/* returns SOP_INTERNAL_ERROR if index is out of bounds.
 *
 * sopv: 1.1
 */
sop_err
sop_verifications_get_signer_count (const sop_verifications *verifs,
                                    size_t index, size_t *out);

/* returns SOP_INTERNAL_ERROR if either verif_index or
 * signer_index is out of bounds.  Yields a pointer to the
 * sop_certs object that could have made the signature.
 *
 * sopv: 1.1
 */
sop_err
sop_verifications_get_signer (const sop_verifications *verifs,
                              size_t verif_index,
                              size_t signer_index,
                              const sop_certs **out);

/* Note: (do we want to get more detailed info
   programmatically?  each verification should also have an
   issuing key fingerprint, a primary key fingerprint, and a
   trailing text string) */

/* verify detached signatures:
 *
 *
 * sopv: 1.0
 */
struct sop_op_verify_st;
typedef struct sop_op_verify_st sop_op_verify;

sop_err
sop_op_verify_new (sop_ctx *sop, sop_op_verify **out);
void
sop_op_verify_free (sop_op_verify *verify);

sop_err
sop_op_verify_not_before (sop_op_verify *verify, sop_time when);
sop_err
sop_op_verify_not_after (sop_op_verify *verify, sop_time when);
sop_err
sop_op_verify_add_signers (sop_op_verify *verify,
                           const sop_certs *signers);

/* if no verifications are possible with the set of signers,
 * this returns SOP_NO_SIGNATURE, and *out is set to NULL
 *
 * sopv: 1.0
 */
sop_err
sop_op_verify_detached_execute (sop_op_verify *verify,
                                const sop_sigs *sigs,
                                const uint8_t *msg,
                                size_t sz,
                                sop_verifications **out);



/* INLINESIGNED object:
 *
 *
 * sopv: 1.0
 */
struct sop_inlinesigned_st;
typedef struct sop_inlinesigned_st sop_inlinesigned;

sop_err
sop_inlinesigned_from_bytes (sop_ctx *sop,
                             const uint8_t *data, size_t len,
                             sop_inlinesigned **out);
/* if the inlinesigned object uses the Cleartext Signing
 * framework, the armor parameter is ignored.
 *
 * sopv: 1.0
 */
void
sop_inlinesigned_free (sop_inlinesigned *inlinesigned);


/* sop inline-verify
 *
 *
 * sopv: 1.0
 */
sop_err
sop_op_verify_inline_execute (sop_op_verify *verify,
                              const sop_inlinesigned *msg,
                              sop_verifications **verifications_out,
                              sop_buf **msg_out);

/* sop validate-userid
 *
 * sopv: 1.2
 */
struct sop_op_validate_userid_st;
typedef struct sop_op_validate_userid_st sop_op_validate_userid;

sop_err
sop_op_validate_userid_new (sop_ctx *sop,
                            sop_op_validate_userid **out);

void
sop_op_validate_userid_free (sop_op_validate_userid *validate);

sop_err
sop_op_validate_userid_add_authority (sop_op_validate_userid *validate,
                                      const sop_certs *authority);

/* Supply the certificates to validate (the CLI's standard-input CERTS).
 * The published sopv 1.2 C API declarations omit this input. */
sop_err
sop_op_validate_userid_add_certs (sop_op_validate_userid *validate,
                                  const sop_certs *certs);

sop_err
sop_op_validate_userid_at (sop_op_validate_userid *validate,
                           sop_time when);

sop_err
sop_op_validate_userid_addr_spec_only (sop_op_validate_userid *validate,
                                       bool addr_spec_only);

sop_err
sop_op_validate_userid_execute (sop_op_validate_userid *validate,
                                const char *userid,
                                bool *out);

#ifdef __cplusplus
}
#endif

#endif /* __SOPV_H__ */
