/*
 * config_cmd.h — hem-tool `config`: the device configuration as the device
 * reports it, the device policy included (read-only).
 *
 * implements: REQ-TOOL-054
 *
 * Public SDK API only (ehem_system_config); hem-tool-core, so the unit tests
 * drive the same code over the fake transport.
 */
#ifndef HEM_CONFIG_CMD_H
#define HEM_CONFIG_CMD_H

#include <stdbool.h>
#include <stdio.h>

#include "ehem/ehem.h"
#include "ehem/system.h"

/* Exit codes (the tool convention; the common 13 / 14 / 15 / 16 besides). */
enum {
    HEM_CONFIG_OK      = 0,
    HEM_CONFIG_RUNTIME = 1,   /* login / device / protocol failure */
    HEM_CONFIG_USAGE   = 2    /* refused before any request */
};

typedef struct {
    const char *passphrase;
    bool        mobile;
    bool        check_firmware; /* REQ-TOOL-031 after the credential check */
    FILE       *out;            /* NULL -> stdout */
    FILE       *err;            /* NULL -> stderr */
} hem_config_opts;

/* The `name: value` lines of `cfg` - only the members the device sent. */
void hem_config_print(FILE *out, const ehem_config_info *cfg);

/* `hem-tool config` (REQ-TOOL-054): one login (scope system:config), one
 * GET /api/system/config, the lines on `out`. 0, 16 (busy), 1, or the
 * common codes. */
int hem_config_run(ehem_ctx *ctx, const hem_config_opts *o);

#endif /* HEM_CONFIG_CMD_H */
