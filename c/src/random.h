/*
 * random.h — hem-tool `random` subcommand.
 *
 * implements: REQ-TOOL-010 (`random <N>` — device random bytes via
 *             ehem_random, SDK 2.0: GET /api/crypto/random/<n>, no key;
 *             --kid was removed in 2.0 - main.c refuses it through the
 *             REQ-TOOL-039 option check)
 *
 * Lives in hem-tool-core (like keys.c / sign.c) so the CLI and the unit
 * tests drive one code path, using ONLY the public SDK API.
 */
#ifndef HEM_RANDOM_H
#define HEM_RANDOM_H

#include <stdbool.h>
#include <stdio.h>

#include "ehem/ehem.h"

/* Exit codes (the shared tool convention). */
enum {
    HEM_RANDOM_OK      = 0,  /* N bytes written */
    HEM_RANDOM_RUNTIME = 1,  /* login / device failure */
    HEM_RANDOM_USAGE   = 2   /* argument / environment error, no I/O done */
};

/* Bounds for N (REQ-TOOL-010 rev 3): 1..8192, the device's maximum of one
 * request (EHEM_RANDOM_MAX_PER_REQUEST). */
#define HEM_RANDOM_N_MAX 8192

typedef struct {
    const char *passphrase;  /* login passphrase; NULL → HEM_RANDOM_USAGE */
    bool        mobile;       /* --mobile: push-confirm auth (REQ-TOOL-018) */
    const char *count_arg;   /* N as the CLI string; parsed/validated here so
                              * the unit tests cover the bounds (1..8192) */
    int         raw;         /* nonzero → raw bytes only; else lowercase hex
                              * + newline */
    FILE       *out;         /* bytes/hex (NULL → stdout) */
    FILE       *err;         /* diagnostics (NULL → stderr) */
    bool        check_firmware; /* REQ-TOOL-031 after the local checks
                                 * (hem_tool_firmware_gate) */
} hem_random_opts;

/*
 * `hem-tool random <N>` (REQ-TOOL-010): read N bytes of the device's random
 * generator via ehem_random (SDK REQ-OPS-010: no key, one keymgmt:search
 * bearer) and write them to o->out. No key is created or deleted.
 */
int hem_random_run(ehem_ctx *ctx, const hem_random_opts *o);

#endif /* HEM_RANDOM_H */
