/*
 * wipe.c — hem-tool `wipe-device` (see wipe.h).
 *
 * implements: REQ-TOOL-022, REQ-TOOL-035
 */
#include "wipe.h"

#include <string.h>

#include "ehem/auth.h"
#include "ehem/system.h"
#include "restart_wait.h"
#include "tool_auth.h"

static void wreport(FILE *err, ehem_ctx *ctx, ehem_rc rc, const char *what)
{
    const ehem_error *e = ehem_last_error(ctx);
    fprintf(err, "error: %s: %s", what, ehem_rc_str(rc));
    if (e->http_status != 0) {
        fprintf(err, " (HTTP %ld)", e->http_status);
    }
    if (e->message[0] != '\0') {
        fprintf(err, " - %s", e->message);
    }
    fputc('\n', err);
    hem_tool_note_rejection(err, ctx);   /* REQ-TOOL-037 */
}

/* Read one line, stripping the newline. False on EOF with nothing read. */
static bool read_line(FILE *f, char *buf, size_t cap)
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

bool hem_wipe_http_url(const char *url, char *out, size_t cap)
{
    const char *rest = url;
    size_t n;
    if (url == NULL || out == NULL || cap == 0) {
        return false;
    }
    if (strncmp(url, "https://", 8) == 0) {
        rest = url + 8;
        n = 7 + strlen(rest);
        if (n + 1 > cap) {
            return false;
        }
        memcpy(out, "http://", 7);
        memcpy(out + 7, rest, strlen(rest) + 1);
        return true;
    }
    n = strlen(url);
    if (n + 1 > cap) {
        return false;
    }
    memcpy(out, url, n + 1);
    return true;
}

int hem_wipe_device_run(ehem_ctx *ctx, const hem_wipe_opts *o)
{
    FILE *in  = (o->in  != NULL) ? o->in  : stdin;
    FILE *out = (o->out != NULL) ? o->out : stdout;
    FILE *err = (o->err != NULL) ? o->err : stderr;
    unsigned attempts = (o->poll_attempts != 0) ? o->poll_attempts
                                                : HEM_WIPE_POLL_ATTEMPTS;
    ehem_ctx *probe = (o->probe != NULL) ? o->probe : ctx;
    ehem_config_info *cfg = NULL;
    char hostname[128];
    char line[256];
    ehem_rc rc;
    int64_t uptime_before = -1;
    const char *pw = o->passphrase;   /* EHEM_PASSPHRASE, or the prompt */

    /* Fail fast, zero traffic: the wipe is passphrase-only (the firmware
     * allows config writes for token sub "U"/"M" only — a mobile bearer
     * carries the authenticator kid), and a run that cannot authenticate
     * must not even read the identity. */
    if (o->mobile) {
        fprintf(err, "error: wipe-device cannot use --mobile - the device "
                     "accepts the wipe only from a passphrase session "
                     "(token sub=\"U\" or \"M\"); set EHEM_PASSPHRASE or "
                     "let hem-tool ask\n");
        return HEM_WIPE_USAGE;
    }
    /* implements: REQ-TOOL-067 - asked when EHEM_PASSPHRASE is unset. */
    if (hem_tool_ask_passphrase(&pw, false, false, false, err) != 0) {
        return HEM_WIPE_USAGE;
    }
    if (pw == NULL) {
        fprintf(err, "error: no passphrase - set EHEM_PASSPHRASE\n");
        return HEM_WIPE_USAGE;
    }

    {
        int fw = hem_tool_firmware_gate(ctx, o->check_firmware, pw, false,
                                        err);
        if (fw != 0) {
            return fw;
        }
    }

    /* 1. Identity, so the operator confirms the RIGHT device. */
    rc = hem_tool_login(ctx, pw, false, err);
    if (rc != EHEM_OK) {
        return hem_tool_login_exit(rc, HEM_WIPE_USAGE, HEM_WIPE_RUNTIME);
    }
    rc = ehem_system_config(ctx, &cfg);
    if (rc != EHEM_OK) {
        wreport(err, ctx, rc, "config");
        return hem_tool_auth_exit(rc, err, HEM_WIPE_RUNTIME);
    }
    if (cfg->hostname == NULL || cfg->hostname[0] == '\0' ||
        strlen(cfg->hostname) >= sizeof hostname) {
        ehem_system_config_free(cfg);
        fprintf(err, "error: the device reports no usable hostname - "
                     "refusing to wipe without an identity to confirm\n");
        return HEM_WIPE_RUNTIME;
    }
    memcpy(hostname, cfg->hostname, strlen(cfg->hostname) + 1);
    fprintf(out,
            "ABOUT TO %s THIS DEVICE (IRREVERSIBLE):\n"
            "  hostname:   %s\n"
            "  instanceid: %s\n"
            "  user:       %s\n",
            o->factory ? "FACTORY-WIPE" : "WIPE", hostname,
            cfg->instanceid != NULL ? cfg->instanceid : "-",
            cfg->user != NULL ? cfg->user : "?");
    /* implements: REQ-TOOL-022 / REQ-TOOL-035 - what the chosen wipe
     * erases on firmware 1.3.1, before the confirmation. */
    fprintf(out,
            "Erased: the configuration, the user and master passwords, the\n"
            "whole key storage - every key, the paired phones, the device's\n"
            "TLS key and certificate records - and the device policy.\n");
    if (o->factory) {
        fprintf(out,
                "FACTORY wipe: a PPA also formats its internal disk - the\n"
                "Encedo Manager web UI (upload it again), the TLS files,\n"
                "uploads, stored certificates and the audit logs. The device\n"
                "then has no TLS at all and answers over http:// only.\n"
                "(An EPA performs a classic wipe.)\n");
    } else {
        fprintf(out,
                "A PPA keeps its internal disk: the Manager web UI and its TLS\n"
                "files (it answers over HTTPS again while uninitialised); use\n"
                "--factory to erase those too.\n");
    }
    fprintf(out, "It comes back UNINITIALISED.\n");
    ehem_system_config_free(cfg);

    /* 2. The confirmation — the hostname, exactly. No --yes exists. */
    fprintf(out, "type the device hostname ('%s') to confirm, anything else "
                 "aborts: ", hostname);
    fflush(out);
    if (!read_line(in, line, sizeof line) || strcmp(line, hostname) != 0) {
        fprintf(out, "aborted - nothing was changed\n");
        return HEM_WIPE_DECLINED;
    }

    /* The uptime before the wipe: a device that restarts without a down gap
     * (the virtual HEM) is recognised by a lower one afterwards. Best
     * effort - without it only the down-then-back shape counts. */
    if (o->wait_back) {
        ehem_status_info *st = NULL;
        if (ehem_system_status(probe, &st) == EHEM_OK) {
            uptime_before = st->uptime;
        }
        ehem_system_status_free(st);
        /* A device that restarted moments ago gets a few seconds first, so
         * the new boot's uptime can still be lower (restart_wait.h). */
        (void)hem_restart_settle(hem_status_probe_ctx, probe,
                                 o->poll_delay_ms, &uptime_before);
    }

    /* 3. The wipe (REQ-SYS-014): classic (configuration and keys) or
     * factory (REQ-TOOL-035: a PPA's disk too). */
    rc = ehem_system_wipeout(ctx, o->factory ? EHEM_WIPE_FACTORY
                                             : EHEM_WIPE_CLASSIC);
    if (rc != EHEM_OK) {
        wreport(err, ctx, rc, "wipeout");
        return hem_tool_auth_exit(rc, err, HEM_WIPE_RUNTIME);
    }
    fprintf(out, "%s accepted: the device erases its configuration and "
                 "restarts in ~2 s.\n"
                 "next: hem-tool --url http://<host> init-device ...\n",
            o->factory ? "factory wipe" : "wipe");
    if (!o->wait_back) {
        return HEM_WIPE_OK;
    }

    /* 4. Wait: see the device restart - down and back, or back with a lower
     * uptime - over the probe context (http://: a factory-wiped PPA has no
     * TLS material any more). */
    fprintf(out, "waiting for the device to restart...\n");
    {
        hem_restart_wait_opts wo;
        ehem_status_info *st = NULL;
        wo.probe         = hem_status_probe_ctx;
        wo.probe_arg     = probe;
        wo.uptime_before = uptime_before;
        wo.attempts      = attempts;
        wo.delay_ms      = o->poll_delay_ms;
        wo.deadline      = 0;
        if (hem_wait_restart(&wo, &st) == EHEM_OK) {
            fprintf(out, "device back (https: %s) - uninitialised; next: "
                         "init-device\n",
                    (st->has_https && st->https) ? "yes" : "no");
            ehem_system_status_free(st);
            return HEM_WIPE_OK;
        }
    }
    fprintf(err, "error: the device did not answer again within the wait - "
                 "check it (power-cycle?) and run `hem-tool --url http://<host> "
                 "status`\n");
    return HEM_WIPE_TIMEOUT;
}
