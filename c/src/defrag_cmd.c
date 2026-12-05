/*
 * defrag_cmd.c — hem-tool `defrag check` / `defrag start` (see
 * defrag_cmd.h).
 *
 * implements: REQ-TOOL-051, REQ-TOOL-052
 */
#include "defrag_cmd.h"

#include <string.h>
#include <time.h>

#include "ehem/auth.h"
#include "tool_auth.h"

static FILE *or_stderr(FILE *f) { return (f != NULL) ? f : stderr; }

/* A report number, or "-" when the device did not send it (-1). */
static const char *num(int64_t v, char *buf, size_t cap)
{
    if (v < 0) {
        return "-";
    }
    snprintf(buf, cap, "%lld", (long long)v);
    return buf;
}

/* implements: REQ-TOOL-051 - the report lines and the verdict. */
void hem_defrag_print_report(FILE *out, const ehem_defrag_report *r)
{
    char a[24], b[24];

    fprintf(out, "used: %s bytes, %s keys\n", num(r->used, a, sizeof a),
            num(r->keys, b, sizeof b));
    fprintf(out, "deleted: %s records, %s bytes\n",
            num(r->deleted, a, sizeof a), num(r->deleted_size, b, sizeof b));
    fprintf(out, "invalid: %s records failing their check\n",
            num(r->invalid, a, sizeof a));
    fprintf(out, "duplicates: %s\n", num(r->duplicates, a, sizeof a));
    if (r->broken < 0) {
        fprintf(out, "broken: -\n");
    } else {
        fprintf(out, "broken: %lld ranges, %s bytes%s\n", (long long)r->broken,
                num(r->broken_size, b, sizeof b),
                r->broken > 0 ? " (the keys in them are lost)" : "");
    }
    fprintf(out, "reserved: %s\n", r->reserved != NULL ? r->reserved : "-");

    if (r->reclaimable) {
        if (r->reclaimable_size > 0) {
            fprintf(out, "reclaimable: yes, %lld bytes - hem-tool defrag start "
                         "reclaims them (it REBOOTS the device)\n",
                    (long long)r->reclaimable_size);
        } else {
            fprintf(out, "reclaimable: yes - hem-tool defrag start reclaims "
                         "it (it REBOOTS the device)\n");
        }
    } else if (r->invalid > 0) {
        fprintf(out, "reclaimable: no - %lld records fail their check; the "
                     "device refuses a reclaim\n", (long long)r->invalid);
    } else {
        fprintf(out, "reclaimable: no - nothing worth reclaiming\n");
    }
    if (r->broken > 0) {
        fprintf(out, "%lld broken ranges: their keys are lost; only a reclaim "
                     "removes the ranges\n", (long long)r->broken);
    }
    if (r->reserved != NULL && strcmp(r->reserved, "ours") == 0) {
        fprintf(out, "a reclaim is pending or was interrupted\n");
    }
}

/* The firmware check (when asked), the login and the report. 0 with *rep
 * set, or the exit code. */
static int read_report(ehem_ctx *ctx, const hem_defrag_opts *o, FILE *err,
                       bool firmware, ehem_defrag_report **rep)
{
    ehem_rc rc;

    *rep = NULL;
    {
        int ret = hem_tool_firmware_gate(ctx, firmware && o->check_firmware,
                                         o->passphrase, o->mobile, err);
        if (ret != 0) {
            return ret;
        }
    }
    rc = hem_tool_login(ctx, o->passphrase, o->mobile, err);
    if (rc != EHEM_OK) {
        return hem_tool_login_exit(rc, HEM_DEFRAG_USAGE, HEM_DEFRAG_RUNTIME);
    }
    rc = ehem_system_defrag_check(ctx, rep);
    if (rc != EHEM_OK) {
        hem_tool_report(err, ctx, rc, "defrag check");
        return hem_tool_fail_exit(ctx, rc, err, HEM_DEFRAG_USAGE,
                                  HEM_DEFRAG_RUNTIME);
    }
    return 0;
}

int hem_defrag_check_run(ehem_ctx *ctx, const hem_defrag_opts *o)
{
    FILE *out = (o->out != NULL) ? o->out : stdout;
    FILE *err = or_stderr(o->err);
    ehem_defrag_report *r = NULL;
    int ret = read_report(ctx, o, err, true, &r);

    if (ret != 0) {
        return ret;
    }
    hem_defrag_print_report(out, r);
    ret = (r->invalid > 0 || r->broken > 0) ? HEM_DEFRAG_CHECK_EXIT_FAULT
                                           : HEM_DEFRAG_OK;
    ehem_defrag_report_free(r);
    return ret;
}

/* Read one line, the ending removed. False at the end of input. */
static bool read_answer(FILE *f, char *buf, size_t cap)
{
    size_t n;
    if (fgets(buf, (int)cap, f) == NULL) {
        buf[0] = '\0';
        return false;
    }
    n = strlen(buf);
    while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r')) {
        buf[--n] = '\0';
    }
    return true;
}

/* implements: REQ-TOOL-052 - the confirmation. y/N (--yes skips it) when no
 * key can be lost; the typed hostname, which --yes does NOT skip, when
 * broken ranges would make their loss final. 0 = go, or the exit code. */
static int confirm(ehem_ctx *ctx, const hem_defrag_opts *o,
                   const ehem_defrag_report *r, FILE *in, FILE *err)
{
    char line[160];

    fprintf(err,
            "WARNING: the device REBOOTS about 2 s after the request - for "
            "every user, and\n"
            "every session token ends. It rewrites its whole key storage at "
            "boot; every key\n"
            "keeps its KID, label and material. A reclaim that cannot finish "
            "safely locks\n"
            "the key storage until Encedo recovers the device.\n");
    if (r->broken > 0) {
        ehem_config_info *cfg = NULL;
        char host[128];
        ehem_rc rc = ehem_system_config(ctx, &cfg);
        if (rc != EHEM_OK) {
            hem_tool_report(err, ctx, rc, "reading the device hostname");
            return hem_tool_fail_exit(ctx, rc, err, HEM_DEFRAG_USAGE,
                                      HEM_DEFRAG_RUNTIME);
        }
        if (cfg->hostname == NULL || cfg->hostname[0] == '\0' ||
            strlen(cfg->hostname) >= sizeof host) {
            ehem_system_config_free(cfg);
            fprintf(err, "error: the device reports no usable hostname - "
                         "nothing sent\n");
            return HEM_DEFRAG_RUNTIME;
        }
        memcpy(host, cfg->hostname, strlen(cfg->hostname) + 1);
        ehem_system_config_free(cfg);
        fprintf(err, "the keys in the %lld broken ranges are LOST for good\n",
                (long long)r->broken);
        if (o->yes) {
            fprintf(err, "(--yes does not skip this question)\n");
        }
        fprintf(err, "type the device hostname ('%s') to confirm, anything "
                     "else aborts: ", host);
        fflush(err);
        if (!read_answer(in, line, sizeof line) || strcmp(line, host) != 0) {
            fprintf(err, "\ndeclined - nothing was sent\n");
            return HEM_DEFRAG_START_EXIT_DECLINED;
        }
        return 0;
    }
    if (o->yes) {
        return 0;
    }
    fprintf(err, "reclaim now? [y/N] ");
    fflush(err);
    if (!read_answer(in, line, sizeof line) || strcmp(line, "y") != 0) {
        fprintf(err, "\ndeclined - nothing was sent\n");
        return HEM_DEFRAG_START_EXIT_DECLINED;
    }
    return 0;
}

/* The status probe of --wait (the context's own when none is given). */
static ehem_rc probe_status(const hem_defrag_opts *o, ehem_ctx *ctx,
                            ehem_status_info **st)
{
    return (o->probe != NULL) ? o->probe(o->probe_arg, st)
                              : hem_status_probe_ctx(ctx, st);
}

int hem_defrag_start_run(ehem_ctx *ctx, const hem_defrag_opts *o)
{
    FILE *in  = (o->in != NULL) ? o->in : stdin;
    FILE *out = (o->out != NULL) ? o->out : stdout;
    FILE *err = or_stderr(o->err);
    ehem_defrag_report *r = NULL;
    ehem_status_info *st = NULL;
    int64_t uptime_before = -1;
    bool started = false;
    ehem_rc rc;
    int ret;
    const char *pw = o->passphrase;   /* EHEM_PASSPHRASE, or the prompt */

    /* The credential check first: a run that cannot log in sends nothing
     * (the login itself is lazy - no request here; REQ-TOOL-067: the
     * passphrase is asked here when EHEM_PASSPHRASE is unset). */
    ret = hem_tool_ask_passphrase(&pw, o->mobile, false, true, err);
    if (ret != 0) {
        return ret;
    }
    if (!o->mobile && pw == NULL) {
        rc = hem_tool_login(ctx, pw, o->mobile, err);
        return hem_tool_login_exit(rc, HEM_DEFRAG_USAGE, HEM_DEFRAG_RUNTIME);
    }
    ret = hem_tool_firmware_gate(ctx, o->check_firmware, pw,
                                 o->mobile, err);
    if (ret != 0) {
        return ret;
    }
    /* One unauthenticated status read: the uptime the --wait rule compares
     * against (a restart without a down gap shows as a lower one). Best
     * effort. */
    if (ehem_system_status(ctx, &st) == EHEM_OK) {
        uptime_before = st->uptime;
    }
    ehem_system_status_free(st);
    st = NULL;

    ret = read_report(ctx, o, err, false, &r);
    if (ret != 0) {
        return ret;
    }
    hem_defrag_print_report(out, r);
    fflush(out);
    if (!r->reclaimable) {
        if (r->invalid > 0) {
            char detail[96];
            snprintf(detail, sizeof detail, "%lld records fail their check - "
                     "the device refuses a reclaim", (long long)r->invalid);
            ehem_defrag_report_free(r);
            return hem_tool_state_refusal(err, detail);
        }
        ehem_defrag_report_free(r);
        fprintf(err, "nothing to reclaim - nothing sent\n");
        return HEM_DEFRAG_OK;
    }
    ret = confirm(ctx, o, r, in, err);
    ehem_defrag_report_free(r);
    r = NULL;
    if (ret != 0) {
        return ret;
    }

    /* A device that restarted moments ago gets a few seconds first, so the
     * new boot's uptime can still be lower (restart_wait.h). */
    if (o->wait && uptime_before >= 0 &&
        uptime_before < HEM_RESTART_MIN_UPTIME) {
        hem_status_probe_fn fn = (o->probe != NULL) ? o->probe
                                                    : hem_status_probe_ctx;
        (void)hem_restart_settle(fn, o->probe != NULL ? o->probe_arg
                                                      : (void *)ctx,
                                 0, &uptime_before);
    }
    rc = ehem_system_defrag_start(ctx, &started, NULL);
    if (rc != EHEM_OK) {
        hem_tool_report(err, ctx, rc, "defrag start");
        return hem_tool_fail_exit(ctx, rc, err, HEM_DEFRAG_USAGE,
                                  HEM_DEFRAG_RUNTIME);
    }
    if (!started) {
        fprintf(err, "nothing to reclaim (the state changed since the "
                     "report) - the device does not restart\n");
        return HEM_DEFRAG_OK;
    }
    fprintf(err, "reclaim requested - the device restarts and rewrites its "
                 "key storage; every session token ends\n");
    if (!o->wait) {
        fprintf(err, "when it answers again: hem-tool status, hem-tool defrag "
                     "check (or use --wait)\n");
        return HEM_DEFRAG_OK;
    }

    {
        hem_restart_wait_opts wo;
        time_t start = time(NULL);
        memset(&wo, 0, sizeof wo);
        wo.probe         = (o->probe != NULL) ? o->probe : hem_status_probe_ctx;
        wo.probe_arg     = (o->probe != NULL) ? o->probe_arg : (void *)ctx;
        wo.uptime_before = uptime_before;
        wo.attempts      = (o->wait_attempts != 0) ? o->wait_attempts
                                                   : HEM_DEFRAG_WAIT_SECONDS;
        wo.delay_ms      = 0;
        wo.deadline      = start + (time_t)HEM_DEFRAG_WAIT_SECONDS;
        if (hem_wait_restart(&wo, &st) != EHEM_OK) {
            fprintf(err, "error: the device did not answer again within ~%u "
                         "s - check it with hem-tool status\n",
                    HEM_DEFRAG_WAIT_SECONDS);
            return HEM_DEFRAG_START_EXIT_TIMEOUT;
        }
        /* The one failure the device reports after the restart: the
         * reclaim could not finish, the key storage is locked. The status
         * that proved the restart may predate the reclaim's verdict, so one
         * more read decides. */
        {
            ehem_status_info *again = NULL;
            if (probe_status(o, ctx, &again) == EHEM_OK) {
                ehem_system_status_free(st);
                st = again;
            }
        }
        if (st->defrag != NULL && strcmp(st->defrag, "service") == 0) {
            ehem_system_status_free(st);
            fprintf(err, "error: the reclaim did not finish: the key storage "
                         "is locked - only Encedo can recover it\n");
            return HEM_DEFRAG_START_EXIT_SERVICE;
        }
        if (st->keystore != NULL && strcmp(st->keystore, "broken") == 0) {
            fprintf(err, "warning: the device reports broken key-chain ranges "
                         "(keystore: broken) - see hem-tool defrag check\n");
        }
        ehem_system_status_free(st);
        fprintf(err, "device back after ~%ld s\n", (long)(time(NULL) - start));
    }
    return HEM_DEFRAG_OK;
}
