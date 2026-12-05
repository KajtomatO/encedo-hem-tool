/*
 * reboot_cmd.c - hem-tool `reboot [--wait]` (see reboot_cmd.h).
 *
 * implements: REQ-TOOL-014
 */
#include <stdio.h>
#include <time.h>

#include "ehem/ehem.h"
#include "ehem/system.h"

#include "reboot_cmd.h"
#include "restart_wait.h"
#include "tool_auth.h"

int hem_reboot_run(ehem_ctx *ctx, const hem_reboot_opts *o)
{
    FILE *err = (o->err != NULL) ? o->err : stderr;
    hem_status_probe_fn probe = o->probe;
    void *probe_arg = o->probe_arg;
    int64_t uptime_before = -1;
    ehem_rc rc;

    if (probe == NULL) {
        probe = hem_status_probe_ctx;
        probe_arg = ctx;
    }
    {
        /* REQ-TOOL-014 rev 3: the status is read once before the request
         * (unauthenticated). The uptime before: a restart without a down gap
         * (the virtual HEM swaps the boot in inside the request) shows as a
         * lower one. Best effort - without it only the down-then-back shape
         * counts. */
        ehem_status_info *st = NULL;
        if (ehem_system_status(ctx, &st) == EHEM_OK) {
            uptime_before = st->uptime;
        }
        ehem_system_status_free(st);
        /* A device that restarted moments ago gets a few seconds first, so
         * the new boot's uptime can still be lower (restart_wait.h). */
        if (o->wait && uptime_before >= 0 &&
            uptime_before < HEM_RESTART_MIN_UPTIME) {
            fprintf(err, "the device restarted %lld s ago - waiting a few "
                         "seconds before the reboot...\n",
                    (long long)uptime_before);
            (void)hem_restart_settle(probe, probe_arg,
                                     o->probe == NULL ? 1000u : 0u,
                                     &uptime_before);
        }
    }
    rc = hem_tool_login(ctx, o->passphrase, o->mobile, err);
    if (rc == EHEM_OK) {
        rc = ehem_system_reboot(ctx);
    }
    if (rc != EHEM_OK) {
        hem_tool_report(err, ctx, rc, "reboot");
        return hem_tool_fail_exit(ctx, rc, err, HEM_REBOOT_USAGE,
                                  HEM_REBOOT_RUNTIME);
    }
    if (ehem_cert_refreshed(ctx)) {
        fprintf(err, "notice: device TLS certificate was invalid (expired) - "
                     "refreshed via check-in; connection re-verified\n");
    }
    fprintf(err, "reboot accepted - the device restarts now; every "
                 "session token of every user ends with the reboot\n");

    if (!o->wait) {
        fprintf(err, "it should answer again in ~30-60 s "
                     "(use --wait to block until then)\n");
        return HEM_REBOOT_OK;
    }

    /* Wait for the restart: the old instance stops answering (the firmware
     * serves for ~2 s after accepting the reboot) and then answers again,
     * or an answer already carries a lower uptime (restart_wait.h). */
    {
        hem_restart_wait_opts wo;
        time_t start = time(NULL);
        wo.probe         = probe;
        wo.probe_arg     = probe_arg;
        wo.uptime_before = uptime_before;
        wo.attempts      = o->wait_attempts != 0 ? o->wait_attempts
                                                 : HEM_REBOOT_WAIT_ATTEMPTS;
        /* The CLI's probe paces itself (request_pace_ms); the ctx probe
         * sleeps a second between probes. */
        wo.delay_ms      = o->probe == NULL ? 1000u : 0u;
        wo.deadline      = start + HEM_REBOOT_WAIT_SECONDS;
        if (hem_wait_restart(&wo, NULL) == EHEM_OK) {
            fprintf(err, "device back after ~%ld s\n",
                    (long)(time(NULL) - start));
            return HEM_REBOOT_OK;
        }
        fprintf(err, "error: device did not return within ~%d s\n",
                HEM_REBOOT_WAIT_SECONDS);
        return HEM_REBOOT_RUNTIME;
    }
}
