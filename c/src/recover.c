/*
 * recover.c — hem-tool `tls-recover`.
 *
 * implements: REQ-TOOL-015
 */
#define _POSIX_C_SOURCE 199309L   /* nanosleep / struct timespec under -std=c99 */

#include "recover.h"
#include "tool_auth.h"

#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#  include <windows.h>            /* Sleep() — MinGW has no POSIX nanosleep */
#else
#  include <time.h>               /* nanosleep / struct timespec */
#endif

#include "ehem/auth.h"
#include "ehem/system.h"

static void sleep_ms(unsigned ms)
{
    if (ms == 0) {
        return;
    }
#ifdef _WIN32
    Sleep(ms);
#else
    {
        struct timespec ts;
        ts.tv_sec  = (time_t)(ms / 1000u);
        ts.tv_nsec = (long)(ms % 1000u) * 1000000L;
        (void)nanosleep(&ts, NULL);
    }
#endif
}

static void rreport(FILE *err, ehem_ctx *ctx, ehem_rc rc, const char *what)
{
    hem_tool_report(err, ctx, rc, what);   /* REQ-TOOL-037: a 400 says so */
}

/* Read the status `https` flag: 1 = serving HTTPS, 0 = not, -1 = status
 * unavailable / flag absent. `formatting` (may be NULL) is set to 1 when
 * the status reports a disk format still running (`format` present and not
 * "done" - a PPA right after an init), to 0 when it reports none; a failed
 * probe leaves it unchanged. */
static int https_state_fmt(ehem_ctx *ctx, int *formatting)
{
    ehem_status_info *st = NULL;
    int state = -1;
    if (ehem_system_status(ctx, &st) == EHEM_OK) {
        state = (st->has_https && st->https) ? 1 : 0;
        if (formatting != NULL) {   /* unchanged when the probe fails */
            *formatting = (st->format != NULL &&
                           strcmp(st->format, "done") != 0) ? 1 : 0;
        }
        ehem_system_status_free(st);
    }
    return state;
}

static int https_state(ehem_ctx *ctx)
{
    return https_state_fmt(ctx, NULL);
}

int hem_tls_recover_run(ehem_ctx *ctx, const hem_recover_opts *o)
{
    FILE *out = (o->out != NULL) ? o->out : stdout;
    FILE *err = (o->err != NULL) ? o->err : stderr;
    unsigned attempts = (o->poll_attempts != 0) ? o->poll_attempts
                                                : HEM_RECOVER_POLL_ATTEMPTS;
    ehem_cert_install_info *info = NULL;
    ehem_rc rc;
    unsigned i;
    int https;
    int formatting = 0;
    const char *pw = o->passphrase;   /* EHEM_PASSPHRASE, or the prompt */

    /* Fail fast BEFORE any probe: recovery MUTATES the device, so a run
     * that cannot possibly authenticate should produce zero traffic. */
    /* implements: REQ-TOOL-067 - asked when EHEM_PASSPHRASE is unset. */
    if (hem_tool_ask_passphrase(&pw, o->mobile, false, true, err) != 0) {
        return HEM_RECOVER_USAGE;
    }
    if (!o->mobile && pw == NULL) {
        fprintf(err, "error: no passphrase - set EHEM_PASSPHRASE, or use "
                     "--mobile\n");
        return HEM_RECOVER_USAGE;
    }

    {
        int fw = hem_tool_firmware_gate(ctx, o->check_firmware, pw,
                                        o->mobile, err);
        if (fw != 0) {
            return fw;
        }
    }

    /* 1. Skip-if-healthy: recovery is for a device that LOST its TLS end. */
    https = https_state_fmt(ctx, &formatting);
    if (!o->force && https == 1) {
        fprintf(out, "nothing to recover: the device already serves HTTPS "
                     "(certificate renewals: hem-tool cert-install)\n");
        return HEM_RECOVER_OK;
    }

    /* Right after an init a PPA formats its disks and refuses every request
     * but status and version (409) until status `format` reads "done":
     * wait for it first (the tls-recover that follows an init). */
    if (formatting) {
        fprintf(out, "the device formats its disks; waiting for it to "
                     "finish...\n");
        for (i = 0; i < attempts && formatting; i++) {
            sleep_ms(o->poll_delay_ms);
            (void)https_state_fmt(ctx, &formatting);
        }
        if (formatting) {
            /* implements: REQ-TOOL-032 - the request is withheld because the
             * device's status says it would refuse it (busy formatting). */
            fprintf(err, "error: the disk format did not finish within the "
                         "wait - re-run once `hem-tool status` shows format: "
                         "done\n");
            return hem_tool_state_refusal(err, "the disks are still being "
                                               "formatted");
        }
        fprintf(out, "disk format done\n");
    }

    /* 2. Clock sync: after a cold boot the RTC is unset and login would fail.
     * Best-effort — the RTC may already be fine. */
    {
        ehem_checkin_info *ci = NULL;
        fprintf(out, "check-in: syncing the device clock...\n");
        rc = ehem_system_checkin(ctx, &ci);
        ehem_checkin_result_free(ci);
        if (rc != EHEM_OK) {
            fprintf(err, "warning: check-in failed (%s) - continuing, the "
                         "clock may already be set\n", ehem_rc_str(rc));
        }
    }

    /* 3. The recovery ceremony (REQ-SYS-013). */
    rc = hem_tool_login(ctx, pw, o->mobile, err);
    if (rc != EHEM_OK) {
        return hem_tool_login_exit(rc, HEM_RECOVER_USAGE, HEM_RECOVER_RUNTIME);
    }
    fprintf(out, "recovering: attestation -> provisioning cloud -> "
                 "install...\n");
    rc = ehem_tls_recover(ctx, o->register_url, &info);
    if (rc == EHEM_ERR_PROTOCOL) {
        rreport(err, ctx, rc, "tls-recover");
        return HEM_RECOVER_NO_BUNDLE;
    }
    if (rc != EHEM_OK) {
        rreport(err, ctx, rc, "tls-recover");
        return hem_tool_auth_exit(rc, err, HEM_RECOVER_RUNTIME);
    }
    fprintf(out, "installed: updated=%s reboot_required=%s\n",
            info->updated ? "yes" : "no",
            info->reboot_required ? "yes" : "no");

    /* 4. Reboot so httpsd starts with the new material, then wait for the
     * device to come back SERVING HTTPS — keyed on the flag, not on mere
     * reachability (the old instance keeps answering for ~2 s). */
    if (info->reboot_required) {
        ehem_cert_install_free(info);
        rc = ehem_system_reboot(ctx);
        if (rc != EHEM_OK) {
            rreport(err, ctx, rc, "reboot");
            return hem_tool_auth_exit(rc, err, HEM_RECOVER_RUNTIME);
        }
        fprintf(out, "rebooting; waiting for the device to return with "
                     "HTTPS...\n");
        for (i = 0; i < attempts; i++) {
            /* poll_delay_ms is VERBATIM (0 = no sleep) — the cert-install
             * convention; the CLI passes the 2 s default explicitly. */
            sleep_ms(o->poll_delay_ms);
            if (https_state(ctx) == 1) {
                fprintf(out, "recovered: the device serves HTTPS again\n");
                return HEM_RECOVER_OK;
            }
        }
        fprintf(err, "error: device did not return serving HTTPS within the "
                     "wait - check it and re-run\n");
        return HEM_RECOVER_TIMEOUT;
    }
    ehem_cert_install_free(info);

    /* No reboot required (unusual) — verify in place. */
    if (https_state(ctx) == 1) {
        fprintf(out, "recovered: the device serves HTTPS\n");
        return HEM_RECOVER_OK;
    }
    fprintf(err, "error: install reported success but the device does not "
                 "serve HTTPS\n");
    return HEM_RECOVER_TIMEOUT;
}
