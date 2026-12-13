/*
 * tool_auth.h — the ONE login chokepoint for every bearer-needing hem-tool
 * subcommand: passphrase vs mobile push confirmation (--mobile).
 *
 * implements: REQ-TOOL-018, REQ-TOOL-067 (the hidden passphrase prompt on
 *             the terminal when EHEM_PASSPHRASE is unset),
 *             REQ-TOOL-031 (the firmware check at connect,
 *             exit 15), REQ-TOOL-032 (exit 16 for a device state refusal),
 *             REQ-TOOL-033 (one credential acquisition per command: the
 *             scope-set prefetch), REQ-TOOL-037 (only a refusal before any
 *             request is a usage error; a device 400 stays a failure)
 *
 * Mode selection: `mobile` wins over a passphrase from the ENVIRONMENT
 * (hem.env is commonly auto-sourced); there is no passphrase flag (the 1.x
 * --passphrase is refused by main.c since 2.0.0, REQ-TOOL-020 rev 6). Without
 * EHEM_PASSPHRASE the passphrase is asked on the terminal, hidden, once per
 * run (REQ-TOOL-067; only once main.c has enabled the prompt). Neither
 * credential → EHEM_ERR_ARG with a message on `err` (callers map it to their
 * USAGE exit).
 *
 * Mobile outcomes: the push happens at the FIRST bearer acquisition (the
 * SDK's lazy ensure-token), so rejected/timeout surface on the command's
 * OPERATION, not on login. Commands route their operation-failure exits
 * through hem_tool_auth_exit() so those outcomes keep ONE tool-wide exit
 * vocabulary on every subcommand (13/14 — above every per-command code;
 * `ext login` keeps its older documented 3/4/5). "Nothing paired" is NOT
 * separately detectable in pure mobile mode — the push goes to nobody and
 * the confirm expires (user decision 2026-08-06: timeout + hint, no
 * pre-check) — so the timeout message points at `hem-tool ext list`.
 */
#ifndef HEM_TOOL_AUTH_H
#define HEM_TOOL_AUTH_H

#include <stdbool.h>
#include <stdio.h>

#include "ehem/ehem.h"
#include "ehem/auth.h"
#include "registry.h"

/* Tool-wide exit codes for the mobile confirmation outcomes. Deliberately
 * ABOVE every per-command exit vocabulary (commands use 0..9). */
enum {
    HEM_TOOL_EXIT_CONFIRM_TIMEOUT = 13,  /* push not answered in time */
    HEM_TOOL_EXIT_REJECTED        = 14   /* rejected on the phone */
};

/* implements: REQ-TOOL-031 - the exit code of a run that meets a device
 * firmware this hem-tool does not support (below 1.3.0, or no readable
 * version; user decision 2026-12-05). The one constant: change it HERE only
 * (conformance/exit-codes.json `common` 15; the conformance_sync gate). */
#define HEM_TOOL_EXIT_FIRMWARE 15

/* implements: REQ-TOOL-032 - the exit code of a device state refusal
 * (EHEM_ERR_STATE: HTTP 409 / 503 - busy, not initialised, a self-test
 * failure state, storage full, an object that already exists, a read-only
 * record), and of a request hem-tool withholds because the device's own
 * status already shows that refusal. Two per-command codes keep their step:
 * init-device / init-wizard 3 (already initialised) and ext pair 4 (the
 * pairing refused). conformance/exit-codes.json `common` 16. */
#define HEM_TOOL_EXIT_STATE 16

/*
 * The firmware check at connect (SDK REQ-SYS-015): one unauthenticated
 * GET /api/system/version through ehem_system_check_firmware(). Returns 0
 * when the run may go on - a supported firmware (1.3.0 or newer), or a
 * transport / device failure, which the command's own first request then
 * meets and reports with its own exit code as before. A firmware below 1.3.0
 * (EHEM_ERR_UNSUPPORTED) or a version the SDK cannot read
 * (EHEM_ERR_PROTOCOL) prints one message on `err` (NULL -> stderr) naming
 * the 1.3.0 minimum and hem-tool 1.3.0 for 1.2.x devices, and returns
 * HEM_TOOL_EXIT_FIRMWARE (15, REQ-TOOL-031).
 */
int hem_tool_check_firmware(ehem_ctx *ctx, FILE *err);

/*
 * implements: REQ-TOOL-067 - the passphrase prompt.
 *
 * hem_tool_ask_passphrase(): when `mobile` is false, `*passphrase` is NULL or
 * empty and the prompt is enabled, ask "passphrase: " on the controlling
 * terminal (/dev/tty; CONIN$ / CONOUT$ on Windows - never stdin / stdout)
 * with the echo off, and point `*passphrase` at the answer. `twice`
 * (init-device: the answer becomes the device's user password) asks again
 * and compares. Asked at most once per run: a later call reuses the answer,
 * which is wiped when the process exits. An empty answer is an answer -
 * the login sends it (DECISIONS item 16, answered 2026-12-13) - except with
 * `twice`, where it would become the device's passphrase. Returns 0, or 2
 * (the usage exit, one line on `err`, nothing sent) for no terminal, the end
 * of input, an empty answer with `twice`, or two different answers (an
 * EHEM_PASSPHRASE that is set but empty counts as unset: the prompt asks).
 * `mobile_hint` adds ", or use --mobile"
 * to the no-terminal line (not for the passphrase-only commands).
 *
 * The prompt is OFF until enabled: hem-tool's main() enables it on the real
 * terminal; the unit tests give a scripted terminal through
 * hem_tool_set_prompt_terminal(). Off, the function returns 0 without
 * asking and leaves `*passphrase` as it was (the caller's own "no
 * passphrase" refusal follows).
 */
int hem_tool_ask_passphrase(const char **passphrase, bool mobile, bool twice,
                            bool mobile_hint, FILE *err);

/* Enable the prompt on the process's controlling terminal (main.c). */
void hem_tool_prompt_enable(void);

/* Test seam: the prompt reads `in` and writes its question to `out` instead
 * of the terminal (both non-NULL enables it); (NULL, NULL) disables the
 * prompt. Either call forgets and wipes an earlier answer. */
void hem_tool_set_prompt_terminal(FILE *in, FILE *out);

/* The number of questions the prompt has put so far (tests). */
unsigned hem_tool_prompt_count(void);

/*
 * The firmware check in a command's order (REQ-TOOL-031, REQ-TOOL-033
 * "Order"): called by a command after its local checks, just before its
 * first request. First the passphrase prompt (REQ-TOOL-067: no credential at
 * hand and the prompt enabled -> asked here; a failed answer returns 2 with
 * nothing sent). Then hem_tool_check_firmware() when `check` is set and a
 * credential is at hand (`mobile`, a non-NULL `passphrase`, or the answer);
 * without one it returns 0 so the credential refusal that follows
 * (hem_tool_login) is a usage error with nothing sent. Returns 0, 2 or
 * HEM_TOOL_EXIT_FIRMWARE.
 */
int hem_tool_firmware_gate(ehem_ctx *ctx, bool check, const char *passphrase,
                           bool mobile, FILE *err);

/* The message of hem_tool_check_firmware() for a refused firmware (`rc`
 * EHEM_ERR_UNSUPPORTED or EHEM_ERR_PROTOCOL, the SDK detail on `ctx`). */
void hem_tool_print_firmware_refusal(ehem_ctx *ctx, ehem_rc rc, FILE *err);

/* The same message with the SDK detail given (NULL or "" = no detail line):
 * for a caller whose later requests cleared the context's error. */
void hem_tool_print_firmware_refusal_detail(ehem_rc rc, const char *detail,
                                            FILE *err);

/*
 * True when `rc` is the SDK's OWN argument refusal - EHEM_ERR_ARG with
 * http_status 0, nothing sent. SDK 2.0 also maps a device 400 to
 * EHEM_ERR_ARG (with http_status 400); hem-tool keeps reporting those as the
 * runtime failure they were in 1.x, so only a local refusal is a usage error.
 */
bool hem_tool_rc_is_local_arg(ehem_ctx *ctx, ehem_rc rc);

/*
 * The exit code of a failed hem_tool_login(): its EHEM_ERR_ARG is always a
 * local refusal (no credential; ehem_login() sends nothing), so `usage`;
 * anything else `runtime`. REQ-TOOL-037.
 */
int hem_tool_login_exit(ehem_rc rc, int usage, int runtime);

/*
 * A request hem-tool withholds because the device's own status / record
 * shows it would be refused for its state (REQ-TOOL-032): prints
 * "the device refused this in its current state: <detail> - see hem-tool
 * status" on `err` (NULL -> stderr) and returns HEM_TOOL_EXIT_STATE.
 */
int hem_tool_state_refusal(FILE *err, const char *detail);

/*
 * Enter the selected auth mode on `ctx` (lazy — no network happens here):
 * mobile → ehem_login_mobile(); else passphrase → ehem_login(); a NULL or
 * empty passphrase → the answer of hem_tool_ask_passphrase() (asked here if
 * it was not asked yet; an empty answer is sent too); no passphrase at all
 * (NULL, the prompt off or not answered) -> EHEM_ERR_ARG. An empty
 * passphrase with the prompt off is sent as it is. Prints a diagnostic to
 * `err` (NULL → stderr) on any failure. In mobile mode a non-NULL passphrase
 * is deliberately ignored.
 */
ehem_rc hem_tool_login(ehem_ctx *ctx, const char *passphrase, bool mobile,
                       FILE *err);

/*
 * Map an OPERATION-failure `rc` to the command's exit code: the mobile
 * confirmation outcomes get their distinct tool-wide codes 13 / 14 (with a
 * message on `err`, NULL → stderr); EHEM_ERR_STATE (the device's 409 / 503:
 * busy, not initialised, a self-test failure state, storage full, an
 * existing object, a read-only record) gets one line pointing at `hem-tool
 * status` and HEM_TOOL_EXIT_STATE (16, REQ-TOOL-032); anything else returns
 * `fallback` unchanged (the caller has already printed its own diagnostic,
 * the SDK detail included). A caller whose step keeps its own code for a
 * state refusal (init-device's 3, ext pair's 4) decides that BEFORE calling.
 */
int hem_tool_auth_exit(ehem_rc rc, FILE *err, int fallback);

/*
 * implements: REQ-TOOL-033 - acquire every scope of a multi-scope command as
 * ONE set (1..8 space-separated exact scopes) with one login, or one phone
 * push under --mobile, before its first authenticated request. Returns 0 on
 * success (an already covered set costs nothing); otherwise prints the
 * detail on `err` (NULL -> stderr) and returns the exit code: 13 / 14 for
 * an unanswered / rejected push, 16 for a state refusal, `runtime_exit` for
 * anything else (an EHEM_ERR_ARG here is the tool's own fixed string - a
 * bug, not a usage error).
 */
int hem_tool_prefetch(ehem_ctx *ctx, const char *scopes, FILE *err,
                      int runtime_exit);

/*
 * The exit code of a failed operation: the device library's OWN argument
 * refusal (nothing sent: a limit, an http:// URL for a TLS-only route) ->
 * `usage`; otherwise hem_tool_auth_exit(rc, err, runtime) (13 / 14 / 16, or
 * `runtime` - a device 400 included, REQ-TOOL-037).
 */
int hem_tool_fail_exit(ehem_ctx *ctx, ehem_rc rc, FILE *err, int usage,
                       int runtime);

/* The REQ-TOOL-037 line "the device rejected the request (HTTP 400)" on
 * `err` (NULL -> stderr) when the context's last error is a device 400;
 * nothing otherwise. hem_tool_report() ends with it; a command with a report
 * format of its own calls it after that report. */
void hem_tool_note_rejection(FILE *err, ehem_ctx *ctx);

/*
 * The common failure report of an operation: "error: <what>: <rc>" and the
 * SDK detail, HTTP status and device payload on `err`; a device 400 adds
 * "the device rejected the request (HTTP 400)" (REQ-TOOL-037: exit 1).
 */
void hem_tool_report(FILE *err, ehem_ctx *ctx, ehem_rc rc, const char *what);

/*
 * The registry's auth class, enforced before any traffic (REQ-TOOL-019 rev 2):
 * a PASSPHRASE_ONLY command invoked with --mobile is a usage error — the
 * device accepts those operations only from a passphrase session (token sub
 * "U", or "M" for config writes; a mobile bearer carries sub=base64(kid)).
 * Prints the reason to `err` (NULL → stderr) and returns 2; otherwise 0.
 * `cmd` may be NULL (unknown command → nothing to check, 0).
 */
int hem_tool_check_auth_class(const hem_command *cmd, bool mobile, FILE *err);

#endif /* HEM_TOOL_AUTH_H */
