/*
 * status_cmd.c — hem-tool `status` (see status_cmd.h).
 *
 * implements: REQ-TOOL-001, REQ-TOOL-031 (status reports first, then exit
 *             15 on an unsupported firmware - one version read),
 *             REQ-TOOL-032 (a 503 soft brick is exit 16), REQ-TOOL-053 (the
 *             firmware 1.3.x health and fault lines)
 */
#include "status_cmd.h"

#include <stdio.h>
#include <string.h>

#include "ehem/system.h"
#include "tool_auth.h"

/* The names of the set fault bits (EHEM_FLS_*), comma-separated. */
static void fault_names(FILE *out, int64_t bits, int runtime_tests_only)
{
    static const struct { int64_t bit; const char *name; } N[] = {
        { EHEM_FLS_KAT, "KAT" }, { EHEM_FLS_TRNG, "TRNG" },
        { EHEM_FLS_TEMP, "temperature" }, { EHEM_FLS_INTEGRITY, "integrity" },
        { EHEM_FLS_MEMORY, "memory" }, { EHEM_FLS_STACK, "stack" },
        { EHEM_FLS_REMOTE_LOCK, "remote lock" },
        { EHEM_FLS_SOFT_BRICK, "soft brick" },
    };
    size_t i, shown = 0;
    for (i = 0; i < sizeof N / sizeof N[0]; i++) {
        if (runtime_tests_only && i >= 4) {
            break;                 /* cc_mode: the four runtime self-tests */
        }
        if (bits & N[i].bit) {
            fprintf(out, "%s%s", shown > 0 ? ", " : "", N[i].name);
            shown++;
        }
    }
    if (shown == 0) {
        fprintf(out, "?");
    }
}

/* The meaning of a status `logger` value (the audit log is not written). */
static const char *logger_meaning(const char *v)
{
    if (strcmp(v, "open") == 0)   return "the session log cannot be created";
    if (strcmp(v, "write") == 0)  return "a write or sync error";
    if (strcmp(v, "rename") == 0) return "the log stays in log.tmp";
    if (strcmp(v, "mqtt") == 0)   return "the broker is unavailable";
    if (strcmp(v, "queue") == 0)  return "events were dropped";
    return "an unknown cause";
}

/* implements: REQ-TOOL-053 - every health field the device sends, one line
 * each with its meaning; the exit code does not change. */
static void print_health(FILE *out, const ehem_status_info *st)
{
    if (st->fls_state == 0) {
        fprintf(out, "  health: OK\n");
    } else {
        fprintf(out, "  health: FAULT 0x%llx (",
                (unsigned long long)st->fls_state);
        fault_names(out, st->fls_state, 0);
        fprintf(out, ") - most operations are refused; see hem-tool "
                     "selftest\n");
    }
    if (st->has_cc_mode) {
        if (st->cc_mode == 0) {
            fprintf(out, "  cc mode: on (every runtime self-test runs)\n");
        } else {
            fprintf(out, "  cc mode: off, runtime tests disabled: ");
            fault_names(out, st->cc_mode, 1);
            fputc('\n', out);
        }
    }
    if (st->format != NULL) {
        if (strcmp(st->format, "done") == 0) {
            fprintf(out, "  disk format: done\n");
        } else {
            fprintf(out, "  disk format: %s (in progress - the device refuses "
                         "everything but status and version until done)\n",
                    st->format);
        }
    }
    if (st->logger != NULL) {
        fprintf(out, "  audit log: NOT BEING WRITTEN (%s: %s)\n", st->logger,
                logger_meaning(st->logger));
    }
    if (st->defrag != NULL) {
        fprintf(out, "  key storage: LOCKED - a reclaim could not finish; key "
                     "operations fail until Encedo recovers the device\n");
    }
    if (st->keystore != NULL) {
        fprintf(out, "  key store: broken ranges - the keys in them are lost; "
                     "see hem-tool defrag check\n");
    }
    if (st->ts != NULL) {
        fprintf(out, "  time: %s UTC\n", st->ts);
    } else if (!st->has_inited) {
        /* An initialised device without a time: its RTC is not set. */
        fprintf(out, "  time: not set (hem-tool checkin sets it)\n");
    }
    if (st->has_fw_upgrade && st->fw_upgrade) {
        fprintf(out, "  firmware: upgraded since power-up - reboot to run it\n");
    }
    if (st->has_tts && !st->tts) {
        fprintf(out, "  trusted time: off\n");
    }
}

static void report(FILE *err, ehem_ctx *ctx, ehem_rc rc, const char *what)
{
    hem_tool_report(err, ctx, rc, what);   /* REQ-TOOL-037: a 400 says so */
}

int hem_status_run(ehem_ctx *ctx, const char *url, FILE *out_in, FILE *err_in)
{
    FILE *out = (out_in != NULL) ? out_in : stdout;
    FILE *err = (err_in != NULL) ? err_in : stderr;
    ehem_status_info *st = NULL;
    ehem_version_info *ver = NULL;
    ehem_rc rc;
    ehem_rc fw_rc;
    char fw_detail[512];
    size_t i;
    int ret;

    rc = ehem_system_status(ctx, &st);
    if (rc != EHEM_OK) {
        report(err, ctx, rc, "system status");
        /* A remote soft brick answers status with 503 (REQ-TOOL-032). */
        return hem_tool_auth_exit(rc, err, 1);
    }
    /* ONE version read serves the report and the firmware verdict
     * (REQ-TOOL-031): the same rule as ehem_system_check_firmware - below
     * 1.3.0, or no version token in fwv - judged here, so `status` sends no
     * second GET /api/system/version. */
    rc = ehem_system_version(ctx, &ver);
    if (rc != EHEM_OK) {
        report(err, ctx, rc, "system version");
        ehem_system_status_free(st);
        return hem_tool_auth_exit(rc, err, 1);
    }
    fw_rc = EHEM_OK;
    fw_detail[0] = '\0';
    if (ver->fw_major < 0) {
        fw_rc = EHEM_ERR_PROTOCOL;
        snprintf(fw_detail, sizeof fw_detail,
                 "cannot read a firmware version from '%s'",
                 ver->fwv != NULL ? ver->fwv : "");
    } else if (ver->fw_major < 1 || (ver->fw_major == 1 && ver->fw_minor < 3)) {
        fw_rc = EHEM_ERR_UNSUPPORTED;
        snprintf(fw_detail, sizeof fw_detail,
                 "device firmware v%d.%d.%d is not supported by this hem-tool "
                 "(requires v1.3.0 or newer)",
                 ver->fw_major, ver->fw_minor, ver->fw_patch);
    }

    fprintf(out, "Device: %s\n", url != NULL ? url : "-");
    if (st->hostname != NULL) {
        fprintf(out, "  hostname: %s\n", st->hostname);
    }
    fprintf(out, "  uptime: %lld s\n", (long long)st->uptime);
    fprintf(out, "  temp: %.1f C\n", st->temp);
    if (st->storage_count > 0) {
        fprintf(out, "  storage: ");
        for (i = 0; i < st->storage_count; i++) {
            fprintf(out, "%s%s", (i > 0) ? ", " : "", st->storage[i]);
        }
        fprintf(out, "\n");
    }
    if (st->has_inited) {
        fprintf(out, "  inited: %s\n", st->inited ? "yes" : "no");
    }
    if (st->has_https) {
        fprintf(out, "  https: %s\n", st->https ? "yes" : "no");
    }
    print_health(out, st);
    fprintf(out, "  hardware: %s\n", ver->hwv != NULL ? ver->hwv : "-");
    if (ver->fw_major >= 0) {
        fprintf(out, "  firmware: %s (version %d.%d.%d)\n",
                ver->fwv != NULL ? ver->fwv : "-", ver->fw_major,
                ver->fw_minor, ver->fw_patch);
    } else {
        fprintf(out, "  firmware: %s\n", ver->fwv != NULL ? ver->fwv : "-");
    }
    /* blv is absent on builds without a bootloader footer (the virtual HEM's
     * "-sim" firmware, release builds without a matching publisher). */
    fprintf(out, "  bootloader: %s\n", ver->blv != NULL ? ver->blv : "-");

    if (ehem_cert_refreshed(ctx)) {
        fprintf(err, "notice: device TLS certificate was invalid (expired) - "
                     "refreshed via check-in; connection re-verified\n");
    }
    ret = 0;
    if (fw_rc == EHEM_ERR_UNSUPPORTED || fw_rc == EHEM_ERR_PROTOCOL) {
        fflush(out);
        hem_tool_print_firmware_refusal_detail(fw_rc, fw_detail, err);
        ret = HEM_TOOL_EXIT_FIRMWARE;
    }
    ehem_system_version_free(ver);
    ehem_system_status_free(st);
    return ret;
}
