/*
 * reboot_cmd.h - hem-tool `reboot [--wait]`: restart the device and,
 * with --wait, block until it answers again.
 *
 * implements: REQ-TOOL-014 (the uptime read before the request, the settle
 *             of a device that restarted moments ago, the reboot itself and
 *             the restart proof of restart_wait.h)
 *
 * hem-tool-core (moved out of main.c in 2.0.0), so the CLI and the
 * `disposable` live test (tests/disposable/test_reboot_disposable.c) drive
 * one code path, using ONLY the public SDK API. The CLI keeps the steps
 * before the first request: the passphrase prompt, the "no passphrase"
 * refusal and the firmware check at connect (make_ctx).
 */
#ifndef HEM_TOOL_REBOOT_CMD_H
#define HEM_TOOL_REBOOT_CMD_H

#include <stdbool.h>
#include <stdio.h>

#include "ehem/ehem.h"
#include "restart_wait.h"

/* Exit codes (the tool convention; the common 13 / 14 / 16 besides). */
enum {
    HEM_REBOOT_OK      = 0,   /* reboot accepted (and, --wait, back) */
    HEM_REBOOT_RUNTIME = 1,   /* login / device failure, or --wait timed out */
    HEM_REBOOT_USAGE   = 2    /* the device library's own refusal */
};

/* The --wait bound: probes at most, and seconds. */
#define HEM_REBOOT_WAIT_ATTEMPTS 180u
#define HEM_REBOOT_WAIT_SECONDS  180

typedef struct {
    const char         *passphrase;
    bool                mobile;
    bool                wait;          /* --wait */
    hem_status_probe_fn probe;         /* --wait probe (and the settle);
                                        * NULL = status over `ctx` */
    void               *probe_arg;
    unsigned            wait_attempts; /* 0 = HEM_REBOOT_WAIT_ATTEMPTS */
    FILE               *err;           /* NULL -> stderr */
} hem_reboot_opts;

/*
 * `hem-tool reboot [--wait]` (REQ-TOOL-014) over `ctx`: one unauthenticated
 * status read (the uptime before; best effort), with --wait a device whose
 * uptime is below HEM_RESTART_MIN_UPTIME settled first, then the login and
 * ehem_system_reboot; with --wait the restart proof (hem_wait_restart).
 * Every message goes to `err`. Returns HEM_REBOOT_* or a common code.
 */
int hem_reboot_run(ehem_ctx *ctx, const hem_reboot_opts *o);

#endif /* HEM_TOOL_REBOOT_CMD_H */
