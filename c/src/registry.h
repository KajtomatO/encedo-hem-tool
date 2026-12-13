/*
 * registry.h — the hem-tool command registry: the SINGLE source of truth
 * for every subcommand's name, synopsis, description, authentication
 * class, and option list. main.c only renders what lives here, so the
 * help/auth documentation can never drift from the command set.
 *
 * implements: REQ-TOOL-017 (default device URL resolution + notice),
 *             REQ-TOOL-068 rev 2 (the device URL's scheme; the commands that
 *             refuse http://, as registry data),
 *             REQ-TOOL-019 (auth-requirement grouping as registry DATA),
 *             REQ-TOOL-020 (per-command help rendered from the registry: the
 *             options and the command's own exit codes; the top page folds a
 *             subcommand family into one line per auth group),
 *             REQ-TOOL-039 (each command's accepted options are the option
 *             list its help renders - one source)
 */
#ifndef HEM_REGISTRY_H
#define HEM_REGISTRY_H

#include <stddef.h>
#include <stdio.h>

/* Authentication requirement (REQ-TOOL-019). The class is DATA here; the
 * behavior it documents is enforced by the commands themselves through the
 * tool_auth chokepoint (proven in test_tool_auth.c):
 *   NONE            — no credentials (status, checkin);
 *   BEARER          — any bearer: passphrase or --mobile;
 *   PASSPHRASE_ONLY — ext pair: the device demands sub="U" for the pairing
 *                     trio (REQ-AUTH-006); mobile bearers carry
 *                     sub=base64(kid) and are rejected. */
typedef enum {
    HEM_AUTH_NONE = 0,
    HEM_AUTH_BEARER,
    HEM_AUTH_PASSPHRASE_ONLY
} hem_auth_class;

/* Where a command is listed in the top-level help (REQ-TOOL-019 rev 2):
 * MAIN = under its auth group; MANUAL_RECOVERY = in the trailing "manual
 * recovery" section (the building blocks `recovery` drives: cert-install,
 * tls-recover). Per-command help still shows the auth class. */
typedef enum {
    HEM_SECTION_MAIN = 0,
    HEM_SECTION_MANUAL_RECOVERY
} hem_cmd_section;

typedef struct {
    const char *flag;   /* spelled with its argument, e.g. "--label LABEL" */
    const char *help;   /* one line */
} hem_cmd_option;

/* One of a command's own exit codes (REQ-TOOL-020 rev 5): the per-command
 * codes of conformance/exit-codes.json, rendered on the command's page (the
 * conformance_sync gate compares the two). The common codes are not listed
 * per command. */
typedef struct {
    int         code;
    const char *text;   /* one short line */
} hem_exit_row;

typedef struct {
    const char *family;    /* NULL for a top-level command; "keys"/"logs"/"ext" */
    const char *name;      /* "status", or the subcommand ("rm" under "keys") */
    const char *synopsis;  /* positional args spelled out */
    const char *summary;   /* ONE line for the grouped top-level listing */
    const char *details;   /* per-command help paragraph (may span lines) */
    hem_auth_class auth;
    const hem_cmd_option *options;   /* this command's own options */
    size_t option_count;
    hem_cmd_section section;         /* listing section; zero = MAIN */
    void (*more)(FILE *f);           /* renders extra per-command help after
                                      * the details (keys gen: the type list,
                                      * REQ-TOOL-027); NULL = none */
    const hem_exit_row *exits;       /* this command's own exit codes */
    size_t exit_count;
} hem_command;

/* A subcommand family (keys, logs, ext): its one-line summary for the folded
 * top-page line and the `help <family>` page (REQ-TOOL-020 rev 5). */
typedef struct {
    const char *name;
    const char *summary;
} hem_family;

/* The full command table (REQ-TOOL-019/020 completeness walks). */
const hem_command *hem_registry_commands(size_t *count);

/* Find a command: (family, name) for two-word commands, (name, NULL) for
 * top-level ones. Returns NULL when unknown. */
const hem_command *hem_registry_find(const char *cmd, const char *subcmd);

/* The family table (REQ-TOOL-020 completeness walks). */
const hem_family *hem_registry_families(size_t *count);

/* The command's full name ("keys rm", "status") into buf; returns buf. */
const char *hem_command_name(const hem_command *c, char *buf, size_t n);

/*
 * REQ-TOOL-039: true when `opt` (an option NAME as typed, without a value:
 * "--label", "-h") is one of `c`'s own options (the option rows its help
 * renders), a shared connection/auth option, or --help / -h / --version.
 */
int hem_registry_accepts(const hem_command *c, const char *opt);

/*
 * REQ-TOOL-039: check every option NAME the command line carried. The first
 * one the command does not take prints ONE line on `err` (NULL -> stderr) -
 * "error: <opt> is not an option of '<command>' - see hem-tool help
 * <command>", or for a removed / redirected option the pointer instead of
 * the help hint (random --kid; init-device's options on init-wizard) - and
 * returns 2; otherwise 0. `c` NULL (an unknown command) -> 0: the dispatch
 * reports it.
 */
int hem_registry_check_options(const hem_command *c, const char *const *opts,
                               size_t n, FILE *err);

/* Human string for an auth class (used by help rendering and tests). */
const char *hem_auth_class_str(hem_auth_class c);

/*
 * Top-level help (REQ-TOOL-019/020): usage line, the shared
 * connection/auth options, then the commands grouped by auth class — one
 * line per command, or per subcommand family within a group (`keys
 * list|pub|gen|rm|update - ...`; a family member alone in its group keeps
 * its full name), NO command-specific options (those live in per-command
 * help), closing with the common exit codes (one row each) and the
 * `hem-tool help <command>` pointer. Every line fits 80 columns (REQ-TOOL-020
 * rev 7: no line cap).
 */
void hem_help_top(FILE *f, const char *version);

/*
 * Per-command help (REQ-TOOL-020): synopsis, auth requirement, details,
 * ONLY that command's options, its own exit codes and the common ones (plus
 * a pointer at the shared options).
 * (cmd, NULL) on a family name prints the family summary. Returns 0 on
 * success, -1 when (cmd, subcmd) names no command or family.
 */
int hem_help_command(FILE *f, const char *cmd, const char *subcmd);

/*
 * REQ-TOOL-017: the built-in default device URL — the product `my`-domain
 * convention (the provisioning cloud registers devices under the `my`
 * domain: api.encedo.com/domain/register/my), not a user-specific address.
 * Tool-side ONLY: the SDK itself takes URLs as explicit parameters.
 * REQ-TOOL-028 rev 3: init-wizard offers the same hostname as its default
 * (user decision 2026-10-19), so both come from one definition.
 */
#define HEM_TOOL_DEFAULT_HOSTNAME "my.ence.do"
#define HEM_TOOL_DEFAULT_URL "https://" HEM_TOOL_DEFAULT_HOSTNAME

/*
 * Resolve the effective device URL: --url flag > EHEM_URL environment >
 * HEM_TOOL_DEFAULT_URL. Never returns NULL. When the default is used, a
 * one-line notice goes to `err` (NULL → stderr) so a user pointed at the
 * wrong device finds out immediately — stdout stays untouched for --raw
 * pipelines.
 */
const char *hem_tool_resolve_url(const char *flag_url, const char *env_url,
                                 FILE *err);

/*
 * REQ-TOOL-068: true when command `c` refuses an http:// device URL - the
 * key and crypto commands (the device serves /api/keymgmt/ and /api/crypto/
 * only over TLS), `attest token` only when given a KID (`with_kid`). The
 * one table behind both the refusal (main.c) and the list of the commands
 * that take http:// (hem_tool_check_url's message). `c` NULL -> true.
 */
int hem_registry_needs_https(const hem_command *c, int with_kid);

/*
 * REQ-TOOL-068: the device URL names its scheme. `url` starting with
 * http:// or https:// (the scheme in any case) and naming a host -> 0;
 * then *fixed is NULL, or - for a scheme not written in lower case - a
 * malloc'd copy with the scheme lowered (the caller frees it). Anything
 * else (no scheme: `prod.ence.do`; a misspelt one: `http:/prod.ence.do`;
 * another one: `ftp://...`; no host; blanks around the URL) -> 2, nothing
 * sent: one `error:` line on `err` (NULL -> stderr) naming `source`
 * ("--url" or "EHEM_URL"; NULL = the built-in default) and the reason,
 * the fix (`give https://prod.ence.do`, the host kept; `give
 * https://<host>` when there is none), then - unless only the blanks were
 * wrong - where http:// is allowed and for what, listed from
 * hem_registry_needs_https. Out of memory -> 1.
 */
int hem_tool_check_url(const char *url, const char *source, char **fixed,
                       FILE *err);

#endif /* HEM_REGISTRY_H */
