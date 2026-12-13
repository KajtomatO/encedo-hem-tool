/*
 * tool_auth.c — shared login chokepoint + mobile-outcome exit mapping.
 *
 * implements: REQ-TOOL-018, REQ-TOOL-031, REQ-TOOL-032, REQ-TOOL-033,
 *             REQ-TOOL-037, REQ-TOOL-067
 */
#include "tool_auth.h"

#include <stdlib.h>
#include <string.h>

#include "ehem/system.h"

#include "prompt.h"
#include "secret_out.h"

static FILE *or_stderr(FILE *f) { return (f != NULL) ? f : stderr; }

/* --- the passphrase prompt (REQ-TOOL-067) ---------------------------------- */

/* The longest answer kept; a longer line is refused (prompt.h TOO_LONG). */
#define HEM_PROMPT_PASSPHRASE_MAX 256

static int      g_prompt_on;          /* 0 off, 1 the terminal, 2 the seam */
static FILE    *g_seam_in;
static FILE    *g_seam_out;
static char     g_answer[HEM_PROMPT_PASSPHRASE_MAX + 1];
static int      g_have_answer;
static int      g_atexit_set;
static unsigned g_questions;

static void forget_answer(void)
{
    hem_tool_wipe(g_answer, sizeof g_answer);
    g_have_answer = 0;
}

static void wipe_at_exit(void)
{
    forget_answer();
}

void hem_tool_prompt_enable(void)
{
    forget_answer();
    g_prompt_on = 1;
    g_seam_in = NULL;
    g_seam_out = NULL;
}

void hem_tool_set_prompt_terminal(FILE *in, FILE *out)
{
    forget_answer();
    g_questions = 0;
    g_seam_in = in;
    g_seam_out = out;
    g_prompt_on = (in != NULL && out != NULL) ? 2 : 0;
}

unsigned hem_tool_prompt_count(void)
{
    return g_questions;
}

/* Open the terminal the prompt talks to: the seam's streams, or the
 * controlling terminal - never stdin / stdout, which may carry a message, a
 * ciphertext or a command's output. 0 on success. */
static int open_terminal(FILE **in, FILE **out)
{
    if (g_prompt_on == 2) {
        *in = g_seam_in;
        *out = g_seam_out;
        return 0;
    }
#ifdef _WIN32
    *in = fopen("CONIN$", "r");
    *out = (*in != NULL) ? fopen("CONOUT$", "w") : NULL;
#else
    *in = fopen("/dev/tty", "r");
    *out = (*in != NULL) ? fopen("/dev/tty", "w") : NULL;
#endif
    if (*in == NULL || *out == NULL) {
        if (*in != NULL) {
            fclose(*in);
        }
        *in = NULL;
        *out = NULL;
        return -1;
    }
    return 0;
}

static void close_terminal(FILE *in, FILE *out)
{
    if (g_prompt_on == 2) {
        return;
    }
    if (in != NULL) {
        fclose(in);
    }
    if (out != NULL) {
        fclose(out);
    }
}

/* implements: REQ-TOOL-067 rev 2 - one hidden question; 0 with the answer
 * in buf, else 2. `allow_empty`:
 * an empty answer is an answer (a login sends it - the device decides,
 * DECISIONS item 16 answered 2026-12-13); without it (init-device: a NEW
 * device passphrase) an empty answer is refused. */
static int ask_once(hem_prompt *p, const char *question, char *buf,
                    size_t cap, bool allow_empty, FILE *err)
{
    int rc;

    g_questions++;
    rc = hem_prompt_secret(p, question, buf, cap);
    if (rc == HEM_PROMPT_EOF) {
        fprintf(err, "error: no passphrase - the input ended\n");
        return 2;
    }
    if (rc == HEM_PROMPT_TOO_LONG) {
        fprintf(err, "error: the passphrase is longer than %d bytes\n",
                HEM_PROMPT_PASSPHRASE_MAX);
        return 2;
    }
    if (buf[0] == '\0' && !allow_empty) {
        fprintf(err, "error: no passphrase - the answer was empty (the "
                     "device's new passphrase cannot be empty)\n");
        return 2;
    }
    return 0;
}

int hem_tool_ask_passphrase(const char **passphrase, bool mobile, bool twice,
                            bool mobile_hint, FILE *err_in)
{
    FILE *err = or_stderr(err_in);
    FILE *tin = NULL, *tout = NULL;
    char again[HEM_PROMPT_PASSPHRASE_MAX + 1];
    hem_prompt p;
    int ret;

    if (passphrase == NULL || mobile ||
        (*passphrase != NULL && (*passphrase)[0] != '\0')) {
        return 0;
    }
    if (g_have_answer) {
        *passphrase = g_answer;      /* once per run (a re-login included) */
        return 0;
    }
    if (g_prompt_on == 0) {
        return 0;
    }
    if (open_terminal(&tin, &tout) != 0) {
        fprintf(err, "error: no passphrase - set EHEM_PASSPHRASE (no terminal "
                     "to ask on)%s\n", mobile_hint ? ", or use --mobile" : "");
        return 2;
    }
    if (!g_atexit_set) {
        g_atexit_set = (atexit(wipe_at_exit) == 0);
    }
    hem_prompt_init(&p, tin, tout, err);
    ret = ask_once(&p, "passphrase: ", g_answer, sizeof g_answer, !twice,
                   err);
    if (ret == 0 && twice) {
        ret = ask_once(&p, "passphrase (again): ", again, sizeof again, false,
                       err);
        if (ret == 0 && strcmp(again, g_answer) != 0) {
            fprintf(err, "error: the two passphrases differ\n");
            ret = 2;
        }
        hem_tool_wipe(again, sizeof again);
    }
    close_terminal(tin, tout);
    if (ret != 0) {
        forget_answer();
        return ret;
    }
    g_have_answer = 1;
    *passphrase = g_answer;
    return 0;
}

ehem_rc hem_tool_login(ehem_ctx *ctx, const char *passphrase, bool mobile,
                       FILE *err_in)
{
    FILE *err = or_stderr(err_in);
    ehem_rc rc;

    if (ctx == NULL) {
        return EHEM_ERR_ARG;
    }
    if (!mobile && hem_tool_ask_passphrase(&passphrase, false, false, true,
                                           err) != 0) {
        return EHEM_ERR_ARG;          /* nothing sent; the line is printed */
    }
    if (mobile) {
        rc = ehem_login_mobile(ctx);
    } else if (passphrase != NULL) {
        /* An empty passphrase (the answer to the prompt, or a caller's "")
         * is sent like any other: the device decides (its 401 is the usual
         * login failure). Only no passphrase at all is refused here. */
        rc = ehem_login(ctx, passphrase);
    } else {
        fprintf(err, "error: needs a passphrase (EHEM_PASSPHRASE, or the "
                     "prompt on a terminal) or --mobile\n");
        return EHEM_ERR_ARG;
    }
    if (rc != EHEM_OK) {
        const ehem_error *e = ehem_last_error(ctx);
        fprintf(err, "error: login: %s\n",
                (e != NULL && e->message[0] != '\0') ? e->message
                                                     : ehem_rc_str(rc));
    }
    return rc;
}

int hem_tool_check_auth_class(const hem_command *cmd, bool mobile, FILE *err)
{
    if (cmd == NULL || !mobile || cmd->auth != HEM_AUTH_PASSPHRASE_ONLY) {
        return 0;
    }
    fprintf(or_stderr(err),
            "error: %s%s%s cannot use --mobile - the device accepts it only "
            "from a passphrase session (token sub=\"U\"%s); a mobile bearer "
            "carries sub=<authenticator kid>. Set EHEM_PASSPHRASE or let "
            "hem-tool ask\n",
            cmd->family != NULL ? cmd->family : "",
            cmd->family != NULL ? " " : "",
            cmd->name,
            cmd->section == HEM_SECTION_MANUAL_RECOVERY ? " or \"M\"" : "");
    return 2;
}

int hem_tool_login_exit(ehem_rc rc, int usage, int runtime)
{
    return (rc == EHEM_ERR_ARG) ? usage : runtime;
}

int hem_tool_state_refusal(FILE *err, const char *detail)
{
    fprintf(or_stderr(err), "the device refused this in its current state: "
                            "%s - see hem-tool status\n",
            (detail != NULL && detail[0] != '\0') ? detail : "-");
    return HEM_TOOL_EXIT_STATE;
}

bool hem_tool_rc_is_local_arg(ehem_ctx *ctx, ehem_rc rc)
{
    const ehem_error *e;

    if (rc != EHEM_ERR_ARG) {
        return false;
    }
    e = (ctx != NULL) ? ehem_last_error(ctx) : NULL;
    return e == NULL || e->http_status == 0;
}

void hem_tool_print_firmware_refusal_detail(ehem_rc rc, const char *detail,
                                            FILE *err_in)
{
    FILE *err = or_stderr(err_in);

    fprintf(err, "error: %s\n",
            rc == EHEM_ERR_UNSUPPORTED
                ? "the device firmware is not supported by this hem-tool"
                : "cannot read the device firmware version");
    if (detail != NULL && detail[0] != '\0') {
        fprintf(err, "  detail: %s\n", detail);
    }
    fprintf(err, "  this hem-tool needs device firmware 1.3.0 or newer; for a "
                 "device on firmware 1.2.x use hem-tool 1.3.0\n");
}

void hem_tool_print_firmware_refusal(ehem_ctx *ctx, ehem_rc rc, FILE *err)
{
    const ehem_error *e = (ctx != NULL) ? ehem_last_error(ctx) : NULL;

    hem_tool_print_firmware_refusal_detail(rc, e != NULL ? e->message : NULL,
                                           err);
}

int hem_tool_check_firmware(ehem_ctx *ctx, FILE *err)
{
    ehem_rc rc;

    if (ctx == NULL) {
        return 0;
    }
    rc = ehem_system_check_firmware(ctx, NULL);
    if (rc == EHEM_ERR_UNSUPPORTED || rc == EHEM_ERR_PROTOCOL) {
        hem_tool_print_firmware_refusal(ctx, rc, err);
        return HEM_TOOL_EXIT_FIRMWARE;
    }
    /* EHEM_OK, or a failure the command's first request meets again and
     * reports with its own exit code (unreachable, TLS, a device status). */
    return 0;
}

int hem_tool_firmware_gate(ehem_ctx *ctx, bool check, const char *passphrase,
                           bool mobile, FILE *err)
{
    /* implements: REQ-TOOL-067 "Order" - after the local checks, before the
     * firmware check: a run that ends with exit 2 has sent nothing. */
    int ret = hem_tool_ask_passphrase(&passphrase, mobile, false, true, err);

    if (ret != 0) {
        return ret;
    }
    if (!check || (!mobile && passphrase == NULL)) {
        return 0;
    }
    return hem_tool_check_firmware(ctx, err);
}

int hem_tool_auth_exit(ehem_rc rc, FILE *err_in, int fallback)
{
    FILE *err = or_stderr(err_in);

    if (rc == EHEM_ERR_STATE) {
        /* implements: REQ-TOOL-032 - the detail (the SDK's cause) is on the
         * caller's report line just above. */
        fprintf(err, "the device refused this in its current state (busy, "
                     "not initialised, a fault state, storage full, an "
                     "existing object or a read-only record) - see hem-tool "
                     "status\n");
        return HEM_TOOL_EXIT_STATE;
    }

    if (rc == EHEM_ERR_CONFIRM_TIMEOUT) {
        fprintf(err, "no answer on the phone in time - is an authenticator "
                     "paired? (hem-tool ext list)\n");
        return HEM_TOOL_EXIT_CONFIRM_TIMEOUT;
    }
    if (rc == EHEM_ERR_USER_REJECTED) {
        fprintf(err, "rejected on the phone\n");
        return HEM_TOOL_EXIT_REJECTED;
    }
    return fallback;
}

void hem_tool_report(FILE *err_in, ehem_ctx *ctx, ehem_rc rc, const char *what)
{
    FILE *err = or_stderr(err_in);
    const ehem_error *e = (ctx != NULL) ? ehem_last_error(ctx) : NULL;

    fprintf(err, "error: %s: %s\n", what, ehem_rc_str(rc));
    if (e == NULL) {
        return;
    }
    if (e->message[0] != '\0') {
        fprintf(err, "  detail: %s\n", e->message);
    }
    if (e->http_status != 0) {
        fprintf(err, "  http status: %ld\n", e->http_status);
    }
    if (e->device_payload != NULL) {
        fprintf(err, "  device: %s\n", e->device_payload);
    }
    hem_tool_note_rejection(err, ctx);
}

void hem_tool_note_rejection(FILE *err_in, ehem_ctx *ctx)
{
    const ehem_error *e = (ctx != NULL) ? ehem_last_error(ctx) : NULL;

    if (e != NULL && e->http_status == 400) {
        /* implements: REQ-TOOL-037 - a device rejection, not a usage error */
        fprintf(or_stderr(err_in), "the device rejected the request "
                                   "(HTTP 400)\n");
    }
}

int hem_tool_prefetch(ehem_ctx *ctx, const char *scopes, FILE *err_in,
                      int runtime_exit)
{
    FILE *err = or_stderr(err_in);
    ehem_rc rc;

    if (ctx == NULL || scopes == NULL) {
        return runtime_exit;
    }
    /* implements: REQ-TOOL-033 - one token for the whole set: one login /
     * one push whose notice names the set (the confirm-notice hook prints
     * the string it is given). */
    rc = ehem_auth_prefetch(ctx, scopes);
    if (rc == EHEM_OK) {
        return 0;
    }
    hem_tool_report(err, ctx, rc, "login");
    return hem_tool_auth_exit(rc, err, runtime_exit);
}

int hem_tool_fail_exit(ehem_ctx *ctx, ehem_rc rc, FILE *err, int usage,
                       int runtime)
{
    if (hem_tool_rc_is_local_arg(ctx, rc)) {
        return usage;
    }
    return hem_tool_auth_exit(rc, err, runtime);
}
