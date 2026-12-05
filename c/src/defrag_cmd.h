/*
 * defrag_cmd.h — hem-tool `defrag check` (the key-storage reclaim report)
 * and `defrag start` (the reclaim itself: it REBOOTS the device).
 *
 * implements: REQ-TOOL-051 (defrag check: exit 3 on a key-storage fault),
 *             REQ-TOOL-052 (defrag start: the report, the two-tier
 *             confirmation, the request; --wait and its exits 4 / 5)
 *
 * Public SDK API only (ehem_system_defrag_check / _start, ehem_system_config,
 * ehem_system_status); hem-tool-core, so the unit tests drive the same code
 * over the fake transport.
 */
#ifndef HEM_DEFRAG_CMD_H
#define HEM_DEFRAG_CMD_H

#include <stdbool.h>
#include <stdio.h>

#include "ehem/ehem.h"
#include "ehem/system.h"
#include "restart_wait.h"

/* Exit codes (the tool convention; the common 13 / 14 / 15 / 16 besides).
 * conformance/exit-codes.json "defrag check" 3, "defrag start" 3 / 4 / 5. */
enum {
    HEM_DEFRAG_OK      = 0,
    HEM_DEFRAG_RUNTIME = 1,   /* login / device / protocol failure */
    HEM_DEFRAG_USAGE   = 2,   /* refused before any request */
    HEM_DEFRAG_CHECK_EXIT_FAULT    = 3,  /* check: invalid or broken > 0 */
    HEM_DEFRAG_START_EXIT_DECLINED = 3,  /* start: not confirmed, nothing sent */
    HEM_DEFRAG_START_EXIT_TIMEOUT  = 4,  /* start --wait: not back in time */
    HEM_DEFRAG_START_EXIT_SERVICE  = 5   /* start --wait: back with the key
                                          * storage locked (defrag: service) */
};

/* --wait bound (the reboot --wait one). */
#define HEM_DEFRAG_WAIT_SECONDS 180u

typedef struct {
    const char *passphrase;
    bool        mobile;
    bool        yes;            /* --yes: skips the y/N only (never the
                                 * hostname when keys would be lost) */
    bool        wait;           /* --wait */
    bool        check_firmware; /* REQ-TOOL-031 after the credential check */
    hem_status_probe_fn probe;  /* --wait probe; NULL = status over `ctx` */
    void       *probe_arg;
    unsigned    wait_attempts;  /* 0 = HEM_DEFRAG_WAIT_SECONDS */
    FILE       *in;             /* confirmation answers (NULL -> stdin) */
    FILE       *out;            /* the report (NULL -> stdout) */
    FILE       *err;            /* warnings, questions, diagnostics
                                 * (NULL -> stderr) */
} hem_defrag_opts;

/* The report, one member per line ("-" for a member the device did not
 * send), then the verdict lines (REQ-TOOL-051). */
void hem_defrag_print_report(FILE *out, const ehem_defrag_report *r);

/* `hem-tool defrag check` (REQ-TOOL-051): 0, 3 (a key-storage fault), 16, 1,
 * or the common codes. Uses passphrase / mobile / check_firmware / out /
 * err of `o`. */
int hem_defrag_check_run(ehem_ctx *ctx, const hem_defrag_opts *o);

/* `hem-tool defrag start [--yes] [--wait]` (REQ-TOOL-052). */
int hem_defrag_start_run(ehem_ctx *ctx, const hem_defrag_opts *o);

#endif /* HEM_DEFRAG_CMD_H */
