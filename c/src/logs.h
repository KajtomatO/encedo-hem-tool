/*
 * logs.h — hem-tool `logs` subcommands (audit-log access).
 *
 * implements: REQ-TOOL-012 (`logs list` / `logs get <id>` / `logs key
 *             [--challenge HEX]` - a host challenge, verified locally)
 *
 * hem-tool-core: the CLI, the unit tests, and the live demos drive one code
 * path, using ONLY the public SDK API. `logs key` verifies the device's proof
 * with the SDK's public ehem_logger_key_verify().
 */
#ifndef HEM_TOOL_LOGS_H
#define HEM_TOOL_LOGS_H

#include <stdbool.h>
#include <stdio.h>

#include "ehem/ehem.h"

enum {
    HEM_LOGS_OK      = 0,
    HEM_LOGS_RUNTIME = 1,   /* login / device failure (message printed) */
    HEM_LOGS_USAGE   = 2,   /* missing passphrase / bad arguments */
    HEM_LOGS_PROOF   = 3    /* logs key: the proof did not verify */
};

typedef struct {
    const char *passphrase;   /* login passphrase; NULL → HEM_LOGS_USAGE */
    bool        mobile;       /* --mobile: push-confirm auth (REQ-TOOL-018) */
    const char *challenge_hex;/* logs key --challenge: 64..128 hex digits
                               * (32..64 bytes); NULL = 32 host-random bytes */
    FILE       *out;          /* payload output (NULL → stdout) */
    FILE       *err;          /* diagnostics (NULL → stderr) */
    bool        check_firmware; /* REQ-TOOL-031 after the local checks
                                 * (hem_tool_firmware_gate) */
} hem_logs_opts;

/*
 * `hem-tool logs list` (REQ-TOOL-012): walk ALL listing pages (advancing by
 * each page's returned count) and print one file id per line on o->out;
 * a "total: N" footer goes to o->err so stdout stays machine-consumable.
 * On an EPA device (route absent → NOT_FOUND) prints an explanatory message
 * and returns HEM_LOGS_RUNTIME.
 */
int hem_logs_list_run(ehem_ctx *ctx, const hem_logs_opts *o);

/*
 * `hem-tool logs get <id> [--out FILE]` (REQ-TOOL-012): download one log
 * file and write its bytes VERBATIM to `out_file` (binary mode) or, when
 * out_file is NULL, to o->out (put into binary mode on Windows — the sign
 * discipline). Unknown id → HEM_LOGS_RUNTIME.
 */
int hem_logs_get_run(ehem_ctx *ctx, const hem_logs_opts *o, const char *id,
                     const char *out_file);

/*
 * `hem-tool logs key [--challenge HEX]` (REQ-TOOL-012 rev 3): draw a 32-byte
 * challenge from the host's random generator (or take o->challenge_hex),
 * have the device sign it (ehem_logger_key_challenge), verify the proof
 * locally (ehem_logger_key_verify) and print key / nonce / nonce_signed as
 * labelled base64 lines and "proof: valid (fresh challenge, N bytes)" on
 * o->out. A proof that does not verify prints "proof: INVALID" and returns
 * HEM_LOGS_PROOF (3).
 */
int hem_logs_key_run(ehem_ctx *ctx, const hem_logs_opts *o);

#endif /* HEM_TOOL_LOGS_H */
