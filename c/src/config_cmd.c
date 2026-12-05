/*
 * config_cmd.c — hem-tool `config` (see config_cmd.h).
 *
 * implements: REQ-TOOL-054
 */
#include "config_cmd.h"

#include <string.h>
#include <time.h>

#include "ehem/auth.h"
#include "init_cmd.h"    /* hem_policy_format (REQ-TOOL-034) */
#include "tool_auth.h"

static FILE *or_stderr(FILE *f) { return (f != NULL) ? f : stderr; }

static const char *yn(bool b) { return b ? "yes" : "no"; }

/* A unix time as UTC "YYYY-MM-DD HH:MM:SSZ"; 0 or less: `zero`. */
static void print_ts(FILE *f, const char *name, int64_t ts, const char *zero)
{
    time_t t;
    struct tm *tmv;
    char buf[32];

    if (ts <= 0) {
        fprintf(f, "%s: %s\n", name, zero);
        return;
    }
    /* Plain gmtime(): the CLI is single-threaded (as selftest.c). */
    t = (time_t)ts;
    tmv = gmtime(&t);
    if (tmv == NULL) {
        fprintf(f, "%s: %lld\n", name, (long long)ts);
        return;
    }
    strftime(buf, sizeof buf, "%Y-%m-%d %H:%M:%SZ", tmv);
    fprintf(f, "%s: %s\n", name, buf);
}

static void print_str(FILE *f, const char *name, const char *v)
{
    if (v != NULL) {
        fprintf(f, "%s: %s\n", name, v);
    }
}

/* implements: REQ-TOOL-054 - identity, the policy, the options, network /
 * storage; only the members present. The user-key change values (spk,
 * nonce) are never surfaced by the device library, so never printed. */
void hem_config_print(FILE *out, const ehem_config_info *cfg)
{
    char pol[96];

    print_str(out, "hostname", cfg->hostname);
    print_str(out, "user", cfg->user);
    print_str(out, "email", cfg->email);
    print_str(out, "instanceid", cfg->instanceid);
    if (cfg->has_iat) {
        print_ts(out, "initialised", cfg->iat, "no");
    }
    if (cfg->has_uts) {
        print_ts(out, "last update", cfg->uts, "-");
    }
    print_str(out, "eid", cfg->eid);
    print_str(out, "eid_sign", cfg->eid_sign);
    print_str(out, "secure element", cfg->genuine_id);
    if (cfg->has_policy) {
        fprintf(out, "policy: %s (set at initialisation; only a wipe changes "
                     "it)\n", hem_policy_format(cfg->policy, pol, sizeof pol));
    } else {
        fprintf(out, "policy: (not reported)\n");
    }
    if (cfg->has_trusted_ts) {
        fprintf(out, "trusted time: %s\n", yn(cfg->trusted_ts));
    }
    if (cfg->has_trusted_backend) {
        fprintf(out, "trusted backend: %s\n", yn(cfg->trusted_backend));
    }
    if (cfg->has_allow_keysearch) {
        fprintf(out, "allow keysearch: %s\n", yn(cfg->allow_keysearch));
    }
    if (cfg->has_dnsd) {
        fprintf(out, "dnsd: %s\n", yn(cfg->dnsd));
    }
    if (cfg->has_http_hsts) {
        fprintf(out, "hsts: %s\n", yn(cfg->http_hsts));
    }
    if (cfg->has_http_dosprot_mode) {
        if (cfg->http_dosprot_mode == 0) {
            fprintf(out, "dos protection: off\n");
        } else {
            fprintf(out, "dos protection: %lld s\n",
                    (long long)cfg->http_dosprot_mode);
        }
    }
    print_str(out, "ip", cfg->ip);
    print_str(out, "origin", cfg->origin);
    if (cfg->has_ctx) {
        fprintf(out, "ctx: %lld\n", (long long)cfg->ctx);
    }
    if (cfg->has_storage_mode) {
        fprintf(out, "storage mode: %lld\n", (long long)cfg->storage_mode);
    }
    if (cfg->has_storage_disk0size) {
        fprintf(out, "disk0 size: %lld sectors\n",
                (long long)cfg->storage_disk0size);
    }
    if (cfg->has_storage_capacity) {
        fprintf(out, "capacity: %lld sectors\n",
                (long long)cfg->storage_capacity);
    }
}

int hem_config_run(ehem_ctx *ctx, const hem_config_opts *o)
{
    FILE *out = (o->out != NULL) ? o->out : stdout;
    FILE *err = or_stderr(o->err);
    ehem_config_info *cfg = NULL;
    ehem_rc rc;

    {
        /* After the credential check (no credential: nothing sent). */
        int ret = hem_tool_firmware_gate(ctx, o->check_firmware,
                                         o->passphrase, o->mobile, err);
        if (ret != 0) {
            return ret;
        }
    }
    rc = hem_tool_login(ctx, o->passphrase, o->mobile, err);
    if (rc != EHEM_OK) {
        return hem_tool_login_exit(rc, HEM_CONFIG_USAGE, HEM_CONFIG_RUNTIME);
    }
    rc = ehem_system_config(ctx, &cfg);
    if (rc != EHEM_OK) {
        hem_tool_report(err, ctx, rc, "config");
        return hem_tool_fail_exit(ctx, rc, err, HEM_CONFIG_USAGE,
                                  HEM_CONFIG_RUNTIME);
    }
    hem_config_print(out, cfg);
    ehem_system_config_free(cfg);
    return HEM_CONFIG_OK;
}
