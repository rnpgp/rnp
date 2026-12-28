#ifndef RNPKEYS_H_
#define RNPKEYS_H_

#include <stdbool.h>
#include <stdio.h>
#include <string>
#include <vector>
#ifdef HAVE_SYS_PARAM_H
#include <sys/param.h>
#else
#include "uniwin.h"
#endif
#include "../rnp/fficli.h"
#include "logging.h"

typedef enum {
    /* commands */
    CMD_NONE = 0,
    CMD_LIST_KEYS = 260,
    CMD_EXPORT_KEY,
    CMD_EXPORT_AUTOCRYPT_KEY,
    CMD_IMPORT,
    CMD_IMPORT_KEYS,
    CMD_IMPORT_SIGS,
    CMD_GENERATE_KEY,
    CMD_EXPORT_REV,
    CMD_REVOKE_KEY,
    CMD_REMOVE_KEY,
    CMD_EDIT_KEY,
    CMD_MIGRATE_PQC,
    CMD_SHOW_PHOTO,
    CMD_AUDIT,
    CMD_SPLIT_PASSPHRASE,
    CMD_REBUILD_KEYRING_CACHE,
    CMD_VERSION,
    CMD_HELP
} optdefs_t;

bool rnp_cmd(cli_rnp_t *rnp, optdefs_t cmd, const char *f);

/**
 * @brief Audit the keys matching the filters against the security profile.
 *
 * @param rnp initialized rnp context with loaded keyrings.
 * @param filters key selectors; an empty list audits every key in the keyring.
 * @param json print machine-readable JSON instead of text.
 * @param out output stream.
 * @return 0 when all audited keys are clean, 1 when the worst finding is a warning,
 *         or 2 when the worst finding is a failure (also for audit errors).
 */
int rnpkeys_audit(cli_rnp_t *                     rnp,
                  const std::vector<std::string> &filters,
                  bool                            json,
                  FILE *                          out);

/**
 * @brief Initializes rnpkeys. Function allocates memory dynamically for
 *        rnp argument, which must be freed by the caller.
 *
 * @param rnp initialized rnp context
 * @param cfg configuration with settings from command line
 * @return true on success, or false otherwise.
 */
bool rnpkeys_init(cli_rnp_t &rnp, const rnp_cfg &cfg);

#endif /* _rnpkeys_ */
