/*
 * hem-tool — a thin CLI over the Encedo HEM C SDK public API.
 *
 * implements: REQ-TOOL-001 (the `status` subcommand),
 *             REQ-TOOL-002 (certificate-refresh notice, `checkin` subcommand),
 *             REQ-TOOL-003 (the `cert-install` subcommand),
 *             REQ-TOOL-004 (the `keys list` subcommand),
 *             REQ-TOOL-006 (the `keys rm` subcommand),
 *             REQ-TOOL-007 (the `keys pub` subcommand),
 *             REQ-TOOL-008 (the `sign` subcommand),
 *             REQ-TOOL-009 (the `keys gen` subcommand),
 *             REQ-TOOL-011 (the `keys update` subcommand),
 *             REQ-TOOL-012 (the `logs` subcommands),
 *             REQ-TOOL-013 (the `selftest` subcommand),
 *             REQ-TOOL-014 (the `reboot` subcommand),
 *             REQ-TOOL-015 (the `tls-recover` subcommand),
 *             REQ-TOOL-024 (ehem_global_init up front, exit 12 on refusal),
 *             REQ-TOOL-025 (`--version` / `version`),
 *             REQ-TOOL-027 (`keys types`, dispatched before the SDK init),
 *             REQ-TOOL-028 (the `init-wizard` subcommand),
 *             REQ-TOOL-031 (the firmware check at connect, exit 15),
 *             REQ-TOOL-039 (an option the command does not take: exit 2),
 *             REQ-TOOL-041 / 042 (`hpke seal` / `hpke open`),
 *             REQ-TOOL-044 / 045 / 046 (`xwing pub` / `encaps` / `decaps`),
 *             REQ-TOOL-047 (`kdf`),
 *             REQ-TOOL-048 / 049 / 050 (`otp code` / `verify` / `derive`),
 *             REQ-TOOL-051 / 052 (`defrag check` / `defrag start`),
 *             REQ-TOOL-054 (`config`),
 *             REQ-TOOL-055 (`verify`), REQ-TOOL-056 (`ecdh`),
 *             REQ-TOOL-057 / 058 (`mac gen` / `mac verify`),
 *             REQ-TOOL-059 / 060 / 062 / 063 (`cipher encrypt` / `decrypt` /
 *             `wrap` / `unwrap`), REQ-TOOL-064 / 065 (`attest show` /
 *             `token`), REQ-TOOL-066 (`keys import`), REQ-TOOL-068 (the
 *             device URL's scheme, checked before any context is made)
 *
 * Consumes ONLY the public headers in include/ehem/ — it doubles as living
 * documentation of the API and as the manual driver for the M1/M2 gates.
 * Argument parsing is dependency-free; the subcommand table is structured so
 * `keys list` / `keys rm` (M3) slot in without reworking main().
 *
 * Usage:
 *   hem-tool [--url URL] [--cacert FILE | --insecure] [--mobile]
 *            <command> [command options]
 * Connection URL comes from --url or the EHEM_URL environment variable; the
 * passphrase from EHEM_PASSPHRASE, else the hidden prompt on the terminal
 * (REQ-TOOL-067). --passphrase, --master-words and --master-secret-hex were
 * removed in 2.0.0: each is exit 2 naming its replacement (REQ-TOOL-020 rev 6,
 * REQ-TOOL-021 rev 6, REQ-TOOL-039 rev 2).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "ehem/auth.h"
#include "ehem/ehem.h"
#include "ehem/system.h"

#include "attest_cmd.h"
#include "cert_install.h"
#include "cipher_cmd.h"
#include "config_cmd.h"
#include "defrag_cmd.h"
#include "ecdh_cmd.h"
#include "ext_cmd.h"
#include "hpke_cmd.h"
#include "init_cmd.h"
#include "kdf_cmd.h"
#include "keys.h"
#include "keytypes.h"
#include "logs.h"
#include "mac_cmd.h"
#include "otp_cmd.h"
#include "random.h"
#include "recover.h"
#include "reboot_cmd.h"
#include "recovery.h"
#include "registry.h"
#include "restart_wait.h"
#include "status_cmd.h"
#include "selftest.h"
#include "sign.h"
#include "startup.h"
#include "wipe.h"
#include "wizard.h"
#include "xwing_cmd.h"
#include "tool_auth.h"
#include "verify_cmd.h"

#define MAX_LABEL_PREFIXES 32
#define MAX_SEEN_OPTIONS   64

typedef struct {
    const char *url;
    const char *cacert;
    int         insecure;
    const char *passphrase;   /* EHEM_PASSPHRASE (NULL when unset or empty;
                               * the prompt of REQ-TOOL-067 then asks) */
    int         force;        /* --force (cert-install) */

    /* keys rm selection/behavior (REQ-TOOL-006). */
    int         all;          /* --all */
    int         dry_run;      /* --dry-run */
    int         assume_yes;   /* --yes */
    const char *prefixes[MAX_LABEL_PREFIXES];  /* --label-prefix (repeatable) */
    size_t      prefix_count;

    /* keys pub / sign output format (REQ-TOOL-007/008). */
    int         hex;          /* --hex */
    int         raw;          /* --raw */

    /* sign inputs (REQ-TOOL-008). */
    const char *alg;          /* --alg (verbatim selector; NULL → default) */
    const char *in_path;      /* --in (message file; NULL → stdin) */
    const char *sigctx;       /* --sigctx (RFC 8032 / FIPS 204 context) */
    int         deterministic;/* --deterministic (RFC 6979 ECDSA nonce) */
    int         p1363;        /* --p1363 (ECDSA as raw r || s) */

    /* keys list (REQ-TOOL-036). */
    int         pubkey;       /* --pubkey */

    /* logs key (REQ-TOOL-012). */
    const char *challenge;    /* --challenge HEX */

    /* keys gen inputs (REQ-TOOL-009). */
    const char *label;        /* --label (required for keys gen) */
    const char *descr;        /* --descr (optional raw-bytes blob) */
    const char *mode;         /* --mode (ECDH|ExDSA|ECDH,ExDSA; NULL → auto) */

    /* logs get output (REQ-TOOL-012). */
    const char *out_path;     /* --out (write the log file here; NULL → stdout) */

    /* ext family (REQ-TOOL-016). */
    int         no_qr;        /* --no-qr (print the QR payload JSON instead) */
    const char *scope;        /* --scope (ext login; NULL → system:config) */
    const char *note;         /* --note (free text for the phone UI) */
    long        timeout_sec;  /* --timeout (ext login confirmation, seconds) */
    const char *notify_url;   /* --notify-url (broker base override) */

    /* reboot behavior (REQ-TOOL-014). */
    int         wait_back;    /* --wait: poll until the device answers again */

    /* init-device inputs (REQ-TOOL-021). */
    const char *user;         /* --user */
    const char *email;        /* --email */
    const char *hostname;     /* --hostname */
    const char *ip;           /* --ip */
    const char *origin;       /* --origin */
    const char *master_file;  /* --master-file */
    const char *policy;       /* --policy (REQ-TOOL-034) */
    const char *csr_out;      /* --csr-out */
    int         master_generate;   /* --master-generate */
    int         storage_mode;      /* --storage-mode */
    int         storage_mode_set;  /* --storage-mode given */
    long long   disk0_size;        /* --disk0-size (sectors) */
    int         disk0_set;         /* --disk0-size given */
    int         factory;           /* --factory (wipe-device, REQ-TOOL-035) */
    int         dnsd;              /* --dnsd */
    int         no_trusted_ts;     /* --no-trusted-ts */
    int         no_trusted_backend;/* --no-trusted-backend */
    int         no_allow_keysearch;/* --no-allow-keysearch */
    int         gen_csr;           /* --gen-csr */
    int         ctx_id;            /* --ctx */
    int         reboot_flag;       /* --reboot */

    /* crypto commands (REQ-TOOL-041 .. 047). */
    const char *x25519_kid;   /* --x25519-kid (the X-Wing pair's CURVE25519) */
    const char *peer_pub;     /* --peer-pub FILE (hpke seal) */
    const char *kem;          /* --kem */
    const char *kdf;          /* --kdf */
    const char *aead;         /* --aead */
    const char *info;         /* --info BYTES */
    const char *aad;          /* --aad BYTES */
    const char *salt;         /* --salt BYTES */
    const char *len;          /* --len N (kdf) */
    const char *enc_path;     /* --enc FILE (hpke open) */
    const char *ct_path;      /* --ct FILE (hpke open) */
    const char *enc_out;      /* --enc-out FILE (hpke seal) */
    const char *ct_out;       /* --ct-out FILE (hpke seal, xwing encaps) */
    const char *ss_out;       /* --ss-out FILE (xwing encaps) */

    /* otp commands (REQ-TOOL-048 .. 050): raw strings, checked in the core. */
    const char *counter;      /* --counter N */
    const char *otp_time;     /* --time T|now (not --timeout) */
    const char *period;       /* --period S */
    const char *digits;       /* --digits 6|8 */
    const char *window;       /* --window W */
    const char *last_step;    /* --last-step M */
    const char *peer_kid;     /* --peer-kid KID2 */

    /* verify / ecdh / mac (REQ-TOOL-055 .. 058): raw strings, checked in the
     * core. */
    const char *sig;          /* --sig BYTES (verify) */
    const char *mac;          /* --mac BYTES (mac verify) */
    const char *hash;         /* --hash H (ecdh, mac) */
    const char *hkdf;         /* --hkdf ALG (ecdh) */

    /* cipher / attest (REQ-TOOL-059 .. 065): raw strings, checked in the
     * core. */
    const char *hkdf_ctx;     /* --hkdf-ctx BYTES (cipher, derived key) */
    const char *iv;           /* --iv BYTES (cipher decrypt / wrap / unwrap) */
    const char *tag;          /* --tag BYTES (cipher decrypt) */
    const char *aud;          /* --aud AUD (attest token) */
    const char *nonce;        /* --nonce BYTES (attest) */
    int         metadata;     /* --metadata (attest token) */
    const char *pop;          /* --pop METHOD (attest token) */
    const char *pop_arg;      /* --pop-arg FILE (attest token) */

    /* auth mode (REQ-TOOL-018). */
    int         mobile;       /* --mobile: push-confirm instead of passphrase */

    /* help (REQ-TOOL-020): -h/--help defers until the command is known so
     * `hem-tool keys rm --help` renders keys-rm help, not the top page. */
    int         want_help;

    /* --version (REQ-TOOL-025): wins over any command, like --help. */
    int         want_version;

    /* REQ-TOOL-039: the option NAMES the command line carried ("--label",
     * not its value; "--url=x" counts as "--url"), checked against the
     * command's registry options once the command is known. */
    char        seen[MAX_SEEN_OPTIONS][32];
    size_t      seen_count;
    int         seen_overflow;   /* more distinct names than fit: refused */
} cli_opts;

/* Record an option name (up to a '=') for the REQ-TOOL-039 check. */
static void note_option(cli_opts *o, const char *a)
{
    size_t n = strcspn(a, "=");
    size_t k;
    if (n >= sizeof o->seen[0]) {
        n = sizeof o->seen[0] - 1;
    }
    /* A repeated option (--label-prefix A --label-prefix B) is one name. */
    for (k = 0; k < o->seen_count; k++) {
        if (strncmp(o->seen[k], a, n) == 0 && o->seen[k][n] == '\0') {
            return;
        }
    }
    if (o->seen_count >= MAX_SEEN_OPTIONS) {
        o->seen_overflow = 1;    /* never skip the check silently */
        return;
    }
    memcpy(o->seen[o->seen_count], a, n);
    o->seen[o->seen_count][n] = '\0';
    o->seen_count++;
}

/* REQ-TOOL-019/020: the top-level page renders from the command
 * registry (single source of truth in hem-tool-core). */
static void usage(FILE *f)
{
    hem_help_top(f, hem_tool_version());
}

/* REQ-TOOL-002: a security-relevant event (the device presented an invalid
 * certificate; the SDK refreshed it via check-in) must be visible. */
static void print_cert_notice(const ehem_ctx *ctx)
{
    if (ehem_cert_refreshed(ctx)) {
        fprintf(stderr,
                "notice: device TLS certificate was invalid (expired) - "
                "refreshed via check-in; connection re-verified\n");
    }
}

/* Print the last-error detail recorded on the context to stderr. */
static void print_last_error(ehem_ctx *ctx, ehem_rc rc, const char *what)
{
    const ehem_error *e = ehem_last_error(ctx);
    fprintf(stderr, "error: %s: %s\n", what, ehem_rc_str(rc));
    if (e != NULL) {
        if (e->message != NULL && e->message[0] != '\0') {
            fprintf(stderr, "  detail: %s\n", e->message);
        }
        if (e->http_status != 0) {
            fprintf(stderr, "  http status: %ld\n", e->http_status);
        }
        if (e->device_payload != NULL) {
            fprintf(stderr, "  device: %s\n", e->device_payload);
        }
    }
    hem_tool_note_rejection(stderr, ctx);   /* REQ-TOOL-037 */
}

/* implements: REQ-TOOL-018 — every mobile push announces what it asks for
 * (one line per scope acquisition; multi-scope commands push more than once). */
static void mobile_push_notice(const char *scope, long timeout_ms, void *arg)
{
    (void)arg;
    fprintf(stderr, "mobile: push sent - approve \"%s\" on your phone "
                    "(waiting up to %ld s)\n", scope, timeout_ms / 1000);
}

/* The CLI connection/auth options as SDK options (shared by make_ctx and the
 * multi-posture `recovery` command). */
static void fill_opts(const cli_opts *o, ehem_options *opts)
{
    ehem_options_init(opts);
    if (o->timeout_sec > 0) {
        /* implements: REQ-TOOL-016 (ext login --timeout → confirm wait) */
        opts->confirm_timeout_ms = o->timeout_sec * 1000L;
    }
    if (o->mobile) {
        /* ext login keeps its own richer push line (hook set only here). */
        opts->confirm_notice = mobile_push_notice;
    }
    if (o->insecure) {
        opts->tls_mode = EHEM_TLS_INSECURE;
    } else if (o->cacert != NULL) {
        opts->tls_mode = EHEM_TLS_CA_FILE;
        opts->ca_file  = o->cacert;
    }
    /* Test hook: point the check-in relay leg somewhere else than the Encedo
     * cloud (the release workflow's expired-certificate check runs against a
     * local fake device and must not post its garbage to api.encedo.com). */
    {
        const char *ci = getenv("EHEM_CHECKIN_URL");
        if (ci != NULL && ci[0] != '\0') {
            opts->checkin_url = ci;
        }
    }
}

/* Create a context from the CLI connection options without talking to the
 * device. Returns 0 and writes *out on success; nonzero exit code otherwise
 * (message already printed). */
static int make_ctx_only(const cli_opts *o, ehem_ctx **out)
{
    ehem_options opts;
    ehem_rc rc;

    if (o->url == NULL || o->url[0] == '\0') {
        fprintf(stderr, "error: no device URL - pass --url or set EHEM_URL\n");
        return 2;
    }
    fill_opts(o, &opts);

    rc = ehem_ctx_create(o->url, &opts, out);
    if (rc != EHEM_OK) {
        fprintf(stderr, "error: invalid URL or options: %s\n", ehem_rc_str(rc));
        return 1;
    }
    return 0;
}

/* make_ctx_only, then the firmware check at connect (SDK REQ-SYS-015): a
 * device below firmware 1.3.0 ends the run here with one message
 * (HEM_TOOL_EXIT_FIRMWARE); a device that does not answer goes on to the
 * command, which reports the failure with its own exit code as before. */
static int make_ctx(const cli_opts *o, ehem_ctx **out)
{
    int ret = make_ctx_only(o, out);

    if (ret != 0) {
        return ret;
    }
    ret = hem_tool_check_firmware(*out, stderr);
    if (ret != 0) {
        ehem_ctx_destroy(*out);
        *out = NULL;
    }
    return ret;
}

/* The key and crypto operations (/api/keymgmt/, /api/crypto/) are TLS-only
 * in the device library (an http:// context is refused before any request);
 * the CLI refuses an http:// URL first, so not even the firmware check or a
 * login goes out (REQ-TOOL-008/009/010/011, REQ-TOOL-033 "Order"). Which
 * commands refuse it is registry data (REQ-TOOL-068: the same table lists
 * the commands that take http:// when a URL has no scheme). `cmd` / `sub`
 * name the command as the registry does (`sub` NULL for a top-level one);
 * `with_kid`: attest token was given a KID. The URL's scheme is lower case
 * here (hem_tool_check_url in main). */
static int crypto_url_ok(const cli_opts *o, const char *cmd, const char *sub,
                         int with_kid)
{
    const hem_command *c = hem_registry_find(cmd, sub);
    char what[64];

    if (o->url == NULL || strncmp(o->url, "http://", 7) != 0) {
        return 0;
    }
    /* Only `attest token` without a KID passes: a command that calls this
     * but that the table does not mark https-only even with a KID is a
     * table slip, refused all the same (fail closed). */
    if (hem_registry_needs_https(c, 1) &&
        !hem_registry_needs_https(c, with_kid)) {
        return 0;
    }
    if (c != NULL) {
        hem_command_name(c, what, sizeof what);
    } else {
        snprintf(what, sizeof what, "%s%s%s", cmd, sub != NULL ? " " : "",
                 sub != NULL ? sub : "");
    }
    fprintf(stderr, "error: %s%s needs the device's https:// URL - key "
                    "and crypto operations are refused over http://\n",
            what, with_kid ? " KID" : "");
    return 2;
}

static int cmd_status(const cli_opts *o)
{
    ehem_ctx *ctx = NULL;
    int ret;

    /* status keeps working on any firmware: it reports first, and only then
     * a firmware this hem-tool does not support ends the run (status_cmd.c;
     * the context is made without the firmware check at connect). */
    ret = make_ctx_only(o, &ctx);
    if (ret != 0) {
        return ret;
    }
    ret = hem_status_run(ctx, o->url, stdout, stderr);
    ehem_ctx_destroy(ctx);
    return ret;
}

static int cmd_checkin(const cli_opts *o)
{
    ehem_ctx *ctx = NULL;
    ehem_checkin_info *res = NULL;
    ehem_rc rc;
    int ret;

    ret = make_ctx(o, &ctx);
    if (ret != 0) {
        return ret;
    }

    rc = ehem_system_checkin(ctx, &res);
    if (rc != EHEM_OK) {
        print_last_error(ctx, rc, "check-in");
        ehem_ctx_destroy(ctx);
        return hem_tool_auth_exit(rc, stderr, 1);   /* 16: a busy device */
    }

    printf("Check-in with %s completed\n", o->url);
    if (res->status != NULL) {
        printf("  status:           %s\n", res->status);
    }
    printf("  cert refreshed:   %s\n", res->cert_updated ? "yes" : "no");
    if (res->cert_updated) {
        /* Firmware 1.3.x stores the delivered certificate during the
         * check-in; its HTTPS server loads it at the next boot. */
        printf("                    (stored on the device - it applies after "
               "a reboot: hem-tool reboot)\n");
    }
    if (res->newfws != NULL && res->newfws[0] != '\0') {
        printf("  firmware update:  available (%s)\n", res->newfws);
    }
    if (res->newuis != NULL && res->newuis[0] != '\0') {
        printf("  manager update:   available (%s)\n", res->newuis);
    }

    ehem_checkin_result_free(res);
    ehem_ctx_destroy(ctx);
    return 0;
}

/* REQ-TOOL-003: harvest the cloud-delivered certificate and install it on a
 * device whose firmware cannot apply it itself, then reboot and verify. */
static int cmd_cert_install(const cli_opts *o)
{
    ehem_ctx *ctx = NULL;
    hem_cert_install_opts co;
    int ret;

    ret = make_ctx(o, &ctx);
    if (ret != 0) {
        return ret;
    }

    memset(&co, 0, sizeof co);
    co.passphrase    = o->passphrase;
    co.mobile       = o->mobile;
    co.force         = o->force;
    co.insecure      = o->insecure;
    co.poll_attempts = HEM_CERT_DEFAULT_POLL_ATTEMPTS;
    co.poll_delay_ms = HEM_CERT_DEFAULT_POLL_DELAY_MS;   /* real wait between polls */
    co.out           = stdout;
    co.err           = stderr;

    ret = hem_cert_install_run(ctx, &co);
    ehem_ctx_destroy(ctx);
    return ret;
}

/* REQ-TOOL-004: read-only inventory of the device's keys, protected keys
 * marked. The listing/marking lives in hem-tool-core (shared with keys rm). */
static int cmd_keys_list(const cli_opts *o)
{
    ehem_ctx *ctx = NULL;
    hem_keys_opts ko;
    int ret;

    ret = crypto_url_ok(o, "keys", "list", 0);
    if (ret != 0) {
        return ret;
    }
    ret = make_ctx_only(o, &ctx);
    if (ret != 0) {
        return ret;
    }

    memset(&ko, 0, sizeof ko);
    ko.passphrase = o->passphrase;
    ko.check_firmware = true;   /* after the local checks */
    ko.mobile     = o->mobile;
    ko.pubkey     = o->pubkey != 0;
    ko.out        = stdout;
    ko.err        = stderr;

    ret = hem_keys_list_run(ctx, &ko);
    print_cert_notice(ctx);
    ehem_ctx_destroy(ctx);
    return ret;
}

/* REQ-TOOL-006: delete keys with the protected-key guard; the selection,
 * partition, prompts, and deletion live in hem-tool-core (shared with tests). */
static int cmd_keys_rm(const cli_opts *o)
{
    ehem_ctx *ctx = NULL;
    hem_keys_rm_opts ko;
    int ret;

    ret = crypto_url_ok(o, "keys", "rm", 0);
    if (ret != 0) {
        return ret;
    }
    ret = make_ctx_only(o, &ctx);
    if (ret != 0) {
        return ret;
    }

    memset(&ko, 0, sizeof ko);
    ko.passphrase   = o->passphrase;
    ko.check_firmware = true;   /* after the local checks */
    ko.mobile       = o->mobile;
    ko.all          = o->all;
    ko.prefixes     = o->prefixes;
    ko.prefix_count = o->prefix_count;
    ko.dry_run      = o->dry_run;
    ko.assume_yes   = o->assume_yes;
    ko.out          = stdout;
    ko.err          = stderr;
    ko.in           = stdin;

    ret = hem_keys_rm_run(ctx, &ko);
    print_cert_notice(ctx);
    ehem_ctx_destroy(ctx);
    return ret;
}

/* REQ-TOOL-007: read-only public material + typed metadata for one key; the
 * fetch/format logic lives in hem-tool-core (shared with the unit test). */
static int cmd_keys_pub(const cli_opts *o, const char *kid)
{
    ehem_ctx *ctx = NULL;
    hem_keys_pub_opts ko;
    int ret;

    if (o->hex && o->raw) {
        fprintf(stderr, "error: --hex and --raw are mutually exclusive\n");
        return 2;
    }

    ret = crypto_url_ok(o, "keys", "pub", 0);
    if (ret != 0) {
        return ret;
    }
    ret = make_ctx_only(o, &ctx);
    if (ret != 0) {
        return ret;
    }

    memset(&ko, 0, sizeof ko);
    ko.passphrase = o->passphrase;
    ko.check_firmware = true;   /* after the local checks */
    ko.mobile     = o->mobile;
    ko.kid        = kid;
    ko.format     = o->raw ? HEM_KEYS_PUB_RAW
                           : (o->hex ? HEM_KEYS_PUB_HEX : HEM_KEYS_PUB_B64);
    ko.out        = stdout;
    ko.err        = stderr;

    ret = hem_keys_pub_run(ctx, &ko);
    if (ko.format != HEM_KEYS_PUB_RAW) {
        print_cert_notice(ctx);       /* raw mode keeps stdout bytes-only */
    }
    ehem_ctx_destroy(ctx);
    return ret;
}

/* REQ-TOOL-008: sign a message with a device key; the input handling,
 * default-alg lookup, and formatting live in hem-tool-core. */
static int cmd_sign(const cli_opts *o, const char *kid)
{
    ehem_ctx *ctx = NULL;
    hem_sign_opts so;
    int ret;

    if (o->hex && o->raw) {
        fprintf(stderr, "error: --hex and --raw are mutually exclusive\n");
        return 2;
    }

    ret = crypto_url_ok(o, "sign", NULL, 0);
    if (ret != 0) {
        return ret;
    }
    ret = make_ctx_only(o, &ctx);
    if (ret != 0) {
        return ret;
    }

    memset(&so, 0, sizeof so);
    so.passphrase = o->passphrase;
    so.check_firmware = true;   /* after the local checks */
    so.mobile     = o->mobile;
    so.kid        = kid;
    so.alg        = o->alg;
    so.in_path    = o->in_path;
    so.sigctx     = o->sigctx;
    so.deterministic = o->deterministic != 0;
    so.p1363      = o->p1363 != 0;
    so.format     = o->raw ? HEM_SIGN_OUT_RAW
                           : (o->hex ? HEM_SIGN_OUT_HEX : HEM_SIGN_OUT_B64);
    so.out        = stdout;
    so.err        = stderr;
    so.in         = stdin;

    ret = hem_sign_run(ctx, &so);
    if (so.format != HEM_SIGN_OUT_RAW) {
        print_cert_notice(ctx);       /* raw mode keeps stdout bytes-only */
    }
    ehem_ctx_destroy(ctx);
    return ret;
}

/* REQ-TOOL-010: device random bytes; the count parsing and the formatting
 * live in hem-tool-core. */
static int cmd_random(const cli_opts *o, const char *count_arg)
{
    ehem_ctx *ctx = NULL;
    hem_random_opts ro;
    int ret;

    ret = crypto_url_ok(o, "random", NULL, 0);
    if (ret != 0) {
        return ret;
    }
    ret = make_ctx_only(o, &ctx);
    if (ret != 0) {
        return ret;
    }

    memset(&ro, 0, sizeof ro);
    ro.passphrase = o->passphrase;
    ro.check_firmware = true;   /* after the local checks */
    ro.mobile     = o->mobile;
    ro.count_arg  = count_arg;
    ro.raw        = o->raw;
    ro.out        = stdout;
    ro.err        = stderr;

    ret = hem_random_run(ctx, &ro);
    if (!ro.raw) {
        print_cert_notice(ctx);       /* raw mode keeps stdout bytes-only */
    }
    ehem_ctx_destroy(ctx);
    return ret;
}

/* REQ-TOOL-009: generate a key on the device; the mode default and error
 * mapping live in hem-tool-core. `type` is the third positional (TYPE). */
static int cmd_keys_gen(const cli_opts *o, const char *type)
{
    ehem_ctx *ctx = NULL;
    hem_keys_gen_opts ko;
    int ret;

    ret = crypto_url_ok(o, "keys", "gen", 0);
    if (ret != 0) {
        return ret;
    }
    ret = make_ctx_only(o, &ctx);
    if (ret != 0) {
        return ret;
    }

    memset(&ko, 0, sizeof ko);
    ko.passphrase = o->passphrase;
    ko.check_firmware = true;   /* after the local checks */
    ko.mobile     = o->mobile;
    ko.type       = type;
    ko.label      = o->label;
    ko.descr      = o->descr;
    ko.mode       = o->mode;
    ko.out        = stdout;
    ko.err        = stderr;

    ret = hem_keys_gen_run(ctx, &ko);
    print_cert_notice(ctx);
    ehem_ctx_destroy(ctx);
    return ret;
}

/* `keys import TYPE` — REQ-TOOL-066. HTTPS only. */
static int cmd_keys_import(const cli_opts *o, const char *type)
{
    ehem_ctx *ctx = NULL;
    hem_keys_import_opts io;
    int ret;

    ret = crypto_url_ok(o, "keys", "import", 0);
    if (ret == 0) {
        ret = make_ctx_only(o, &ctx);
    }
    if (ret != 0) {
        return ret;
    }
    memset(&io, 0, sizeof io);
    io.passphrase = o->passphrase;
    io.mobile     = o->mobile != 0;
    io.type       = type;
    io.label      = o->label;
    io.descr      = o->descr;
    io.mode       = o->mode;
    io.in_path    = o->in_path;
    io.check_firmware = true;   /* after the local checks */
    ret = hem_keys_import_run(ctx, &io);
    print_cert_notice(ctx);
    ehem_ctx_destroy(ctx);
    return ret;
}

static int cmd_keys_update(const cli_opts *o, const char *kid)
{
    ehem_ctx *ctx = NULL;
    hem_keys_update_opts uo;
    int ret;

    ret = crypto_url_ok(o, "keys", "update", 0);
    if (ret != 0) {
        return ret;
    }
    ret = make_ctx_only(o, &ctx);
    if (ret != 0) {
        return ret;
    }

    memset(&uo, 0, sizeof uo);
    uo.passphrase = o->passphrase;
    uo.check_firmware = true;   /* after the local checks */
    uo.mobile     = o->mobile;
    uo.kid        = kid;
    uo.label      = o->label;
    uo.descr      = o->descr;
    uo.assume_yes = o->assume_yes;
    uo.out        = stdout;
    uo.err        = stderr;
    uo.in         = stdin;

    ret = hem_keys_update_run(ctx, &uo);
    print_cert_notice(ctx);
    ehem_ctx_destroy(ctx);
    return ret;
}

/* Dispatch the `keys` command group (list / pub / gen / rm / update). */
static int cmd_keys(const cli_opts *o, const char *subcmd, const char *arg)
{
    if (subcmd == NULL) {
        fprintf(stderr, "error: 'keys' needs a subcommand "
                        "(list, pub, gen, import, rm, update, types)\n");
        usage(stderr);
        return 2;
    }
    /* Only `pub` (KID), `gen` / `import` (TYPE) and `update` (KID) take a
     * positional. */
    if (arg != NULL && strcmp(subcmd, "pub") != 0 &&
        strcmp(subcmd, "gen") != 0 && strcmp(subcmd, "import") != 0 &&
        strcmp(subcmd, "update") != 0) {
        fprintf(stderr, "error: unexpected argument '%s'\n", arg);
        usage(stderr);
        return 2;
    }
    if (strcmp(subcmd, "list") == 0) {
        return cmd_keys_list(o);
    }
    if (strcmp(subcmd, "pub") == 0) {
        return cmd_keys_pub(o, arg);
    }
    if (strcmp(subcmd, "gen") == 0) {
        return cmd_keys_gen(o, arg);
    }
    if (strcmp(subcmd, "import") == 0) {
        return cmd_keys_import(o, arg);
    }
    if (strcmp(subcmd, "rm") == 0) {
        return cmd_keys_rm(o);
    }
    if (strcmp(subcmd, "update") == 0) {
        return cmd_keys_update(o, arg);
    }
    fprintf(stderr, "error: unknown keys subcommand '%s'\n", subcmd);
    usage(stderr);
    return 2;
}

/* Dispatch the `logs` command group (list / get / key) — REQ-TOOL-012. */
static int cmd_logs(const cli_opts *o, const char *subcmd, const char *arg)
{
    ehem_ctx *ctx = NULL;
    hem_logs_opts lo;
    int ret;

    if (subcmd == NULL) {
        fprintf(stderr, "error: 'logs' needs a subcommand (list, get, key)\n");
        usage(stderr);
        return 2;
    }
    if (arg != NULL && strcmp(subcmd, "get") != 0) {
        fprintf(stderr, "error: unexpected argument '%s'\n", arg);
        usage(stderr);
        return 2;
    }

    ret = make_ctx_only(o, &ctx);
    if (ret != 0) {
        return ret;
    }
    memset(&lo, 0, sizeof lo);
    lo.passphrase = o->passphrase;
    lo.check_firmware = true;   /* after the local checks */
    lo.mobile     = o->mobile;
    lo.challenge_hex = o->challenge;
    lo.out        = stdout;
    lo.err        = stderr;

    if (strcmp(subcmd, "list") == 0) {
        ret = hem_logs_list_run(ctx, &lo);
    } else if (strcmp(subcmd, "get") == 0) {
        ret = hem_logs_get_run(ctx, &lo, arg, o->out_path);
    } else if (strcmp(subcmd, "key") == 0) {
        ret = hem_logs_key_run(ctx, &lo);
    } else {
        fprintf(stderr, "error: unknown logs subcommand '%s'\n", subcmd);
        usage(stderr);
        ret = 2;
    }
    print_cert_notice(ctx);
    ehem_ctx_destroy(ctx);
    return ret;
}

/* The --wait probe of `reboot`: a fresh short-timeout context per probe (no
 * connection or session state carried across the restart), the CLI's TLS
 * options, probes spaced >= 1 s by the SDK's own request pacing. */
static ehem_rc reboot_probe(void *arg, ehem_status_info **out)
{
    const cli_opts *o = (const cli_opts *)arg;
    ehem_options opts;
    ehem_ctx *probe = NULL;
    ehem_rc rc;

    ehem_options_init(&opts);
    if (o->insecure) {
        opts.tls_mode = EHEM_TLS_INSECURE;
    } else if (o->cacert != NULL) {
        opts.tls_mode = EHEM_TLS_CA_FILE;
        opts.ca_file  = o->cacert;
    }
    opts.connect_timeout_ms = 3000;
    opts.total_timeout_ms   = 4000;
    opts.request_pace_ms    = 1000;
    rc = ehem_ctx_create(o->url, &opts, &probe);
    if (rc == EHEM_OK) {
        rc = ehem_system_status(probe, out);
    }
    ehem_ctx_destroy(probe);
    return rc;
}

/* `reboot [--wait]` — REQ-TOOL-014 over the REQ-SYS-005 binding. With
 * --wait, poll status until the device has restarted (bounded ~180 s; the
 * loop is paced by each probe's request pacing — no sleep needed). */
static int cmd_reboot(const cli_opts *o, int wait_back)
{
    ehem_ctx *ctx = NULL;
    hem_reboot_opts ro;
    int ret;

    const char *pw = o->passphrase;

    /* implements: REQ-TOOL-067 - asked (EHEM_PASSPHRASE unset) before the
     * first request. */
    ret = hem_tool_ask_passphrase(&pw, o->mobile != 0, false, true, stderr);
    if (ret != 0) {
        return ret;
    }
    if (!o->mobile && pw == NULL) {
        fprintf(stderr, "error: no passphrase - set EHEM_PASSPHRASE, or use "
                        "--mobile\n");
        return 2;
    }
    ret = make_ctx(o, &ctx);
    if (ret != 0) {
        return ret;
    }
    /* The rest - the uptime read, the settle, the reboot and the --wait
     * restart proof - is hem-tool-core (reboot_cmd.c), which the disposable
     * live test drives too. */
    memset(&ro, 0, sizeof ro);
    ro.passphrase = pw;
    ro.mobile     = o->mobile != 0;
    ro.wait       = wait_back != 0;
    ro.probe      = reboot_probe;
    ro.probe_arg  = (void *)o;
    ro.err        = stderr;
    ret = hem_reboot_run(ctx, &ro);
    ehem_ctx_destroy(ctx);
    return ret;
}

/* `tls-recover [--force]` — REQ-TOOL-015. */
/* `ext pair|list|login` (REQ-TOOL-016). */
static int cmd_ext(const cli_opts *o, const char *subcmd)
{
    ehem_ctx *ctx = NULL;
    int ret;

    if (subcmd == NULL) {
        fprintf(stderr, "error: ext needs a subcommand (pair | list | login)\n");
        usage(stderr);
        return 2;
    }
    ret = make_ctx_only(o, &ctx);
    if (ret != 0) {
        return ret;
    }

    if (strcmp(subcmd, "pair") == 0) {
        hem_ext_pair_opts po;
        memset(&po, 0, sizeof po);
        po.passphrase = o->passphrase;
        po.mobile     = o->mobile;
        po.notify_url = o->notify_url;
        po.no_qr      = o->no_qr;
        po.check_firmware = true;   /* after the local checks */
        ret = hem_ext_pair_run(ctx, &po);
    } else if (strcmp(subcmd, "list") == 0) {
        /* A key search: https:// only. Then the firmware check, unless the
         * credential is missing (hem_tool_login refuses that, nothing sent). */
        ret = crypto_url_ok(o, "ext", "list", 0);
        if (ret == 0) {
            ret = hem_tool_firmware_gate(ctx, true, o->passphrase,
                                         o->mobile != 0, stderr);
        }
        if (ret == 0) {
            ret = hem_ext_list_run(ctx, o->passphrase, o->mobile != 0, NULL,
                                   NULL);
        }
    } else if (strcmp(subcmd, "login") == 0) {
        hem_ext_login_opts lo;
        memset(&lo, 0, sizeof lo);
        lo.scope      = o->scope;
        lo.note       = o->note;
        lo.passphrase = o->passphrase;
        lo.timeout_ms = (o->timeout_sec > 0) ? o->timeout_sec * 1000L : 0;
        lo.check_firmware = true;   /* after the --scope check */
        ret = hem_ext_login_run(ctx, &lo);
    } else {
        fprintf(stderr, "error: unknown ext subcommand '%s'\n", subcmd);
        usage(stderr);
        ret = 2;
    }

    ehem_ctx_destroy(ctx);
    return ret;
}

/* `init-device ...` — REQ-TOOL-021 (attended-only, REQ-TEST-007). */
static int cmd_init_device(const cli_opts *o)
{
    ehem_ctx *ctx = NULL;
    hem_init_opts io;
    int ret;

    ret = make_ctx_only(o, &ctx);
    if (ret != 0) {
        return ret;
    }
    memset(&io, 0, sizeof io);
    io.passphrase         = o->passphrase;
    io.check_firmware     = true;   /* after the local checks */
    /* REQ-TOOL-021 rev 6: the master secret never on the command line - the
     * environment, --master-file or --master-generate. */
    io.master_words       = getenv("EHEM_MASTER_WORDS");
    io.master_hex         = getenv("EHEM_MASTER_SECRET_HEX");
    io.master_file        = o->master_file;
    io.master_generate    = o->master_generate;
    io.policy_list        = o->policy;
    io.user               = o->user;
    io.email              = o->email;
    io.hostname           = o->hostname;
    io.ip                 = o->ip;
    io.storage_mode       = o->storage_mode;
    io.storage_mode_set   = o->storage_mode_set != 0;
    io.disk0_size         = o->disk0_size;
    io.disk0_set          = o->disk0_set != 0;
    io.origin             = o->origin;
    io.dnsd               = o->dnsd;
    io.no_trusted_ts      = o->no_trusted_ts;
    io.no_trusted_backend = o->no_trusted_backend;
    io.no_allow_keysearch = o->no_allow_keysearch;
    io.gen_csr            = o->gen_csr;
    io.ctx_id             = o->ctx_id;
    io.csr_out            = o->csr_out;
    io.reboot             = o->reboot_flag;
    io.poll_delay_ms      = HEM_INIT_POLL_DELAY_MS;
    io.out                = stdout;
    io.err                = stderr;

    ret = hem_init_device_run(ctx, &io);
    ehem_ctx_destroy(ctx);
    return ret;
}

/* `init-wizard` — REQ-TOOL-028 (attended-only, REQ-TEST-007). The wizard asks
 * for every input itself; --url / EHEM_URL is its only pre-fill (settled at
 * STEP-M12-050: nothing secret from the environment in an interactive flow).
 * init-device's input flags are refused, and secrets in the environment are
 * ignored with a notice. */
static int cmd_init_wizard(const cli_opts *o)
{
    ehem_ctx *ctx = NULL;
    hem_wizard_opts wo;
    int ret;

    if (o->user != NULL || o->email != NULL ||
        o->hostname != NULL || o->ip != NULL || o->origin != NULL ||
        o->master_file != NULL || o->policy != NULL ||
        o->master_generate || o->csr_out != NULL || o->storage_mode_set ||
        o->disk0_set || o->dnsd || o->no_trusted_ts ||
        o->no_trusted_backend || o->no_allow_keysearch || o->gen_csr ||
        o->ctx_id != 0 || o->reboot_flag) {
        fprintf(stderr, "error: init-wizard asks for every value itself - "
                        "for a scripted run with flags use init-device\n");
        return 2;
    }
    if ((o->passphrase != NULL && o->passphrase[0] != '\0') ||
        getenv("EHEM_MASTER_WORDS") != NULL ||
        getenv("EHEM_MASTER_SECRET_HEX") != NULL) {
        fprintf(stderr, "notice: init-wizard ignores EHEM_PASSPHRASE, "
                        "EHEM_MASTER_WORDS and EHEM_MASTER_SECRET_HEX - it "
                        "asks for the passphrase and the master secret\n");
    }
    /* The firmware check is the wizard's own first step (REQ-TOOL-028 rev
     * 7), so the context is made without it. */
    ret = make_ctx_only(o, &ctx);
    if (ret != 0) {
        return ret;
    }
    memset(&wo, 0, sizeof wo);
    wo.url           = o->url;
    wo.in            = stdin;
    wo.out           = stdout;
    wo.err           = stderr;
    wo.poll_delay_ms = HEM_INIT_POLL_DELAY_MS;
    ret = hem_init_wizard_run(ctx, &wo);
    ehem_ctx_destroy(ctx);
    return ret;
}

/* `recovery` — REQ-TOOL-023: three postures on one device. */
static int cmd_recovery(const cli_opts *o)
{
    ehem_options opts;
    ehem_ctx *https = NULL, *insecure = NULL, *http = NULL;
    hem_recovery_opts ro;
    char http_url[512];
    int ret;

    if (o->url == NULL || o->url[0] == '\0') {
        fprintf(stderr, "error: no device URL - pass --url or set EHEM_URL\n");
        return 2;
    }
    /* The probe: the configured trust, automatic recovery OFF so the TLS
     * verdict surfaces (ehem_error.tls_expired) instead of being repaired
     * behind our back. */
    fill_opts(o, &opts);
    opts.no_auto_checkin = 1;
    if (ehem_ctx_create(o->url, &opts, &https) != EHEM_OK) {
        fprintf(stderr, "error: invalid URL or options\n");
        return 1;
    }
    /* The expired-certificate install leg. */
    fill_opts(o, &opts);
    opts.tls_mode = EHEM_TLS_INSECURE;
    opts.ca_file  = NULL;
    if (ehem_ctx_create(o->url, &opts, &insecure) != EHEM_OK) {
        insecure = NULL;
    }
    /* The HTTPS-down leg. */
    if (hem_wipe_http_url(o->url, http_url, sizeof http_url)) {
        ehem_options_init(&opts);
        if (ehem_ctx_create(http_url, &opts, &http) != EHEM_OK) {
            http = NULL;
        }
    }

    memset(&ro, 0, sizeof ro);
    ro.passphrase    = o->passphrase;
    ro.mobile        = o->mobile != 0;
    ro.ctx_https     = https;
    ro.ctx_insecure  = insecure;
    ro.ctx_http      = http;
    ro.poll_delay_ms = HEM_RECOVERY_POLL_DELAY_MS;
    ro.out           = stdout;
    ro.err           = stderr;

    ret = hem_recovery_run(&ro);
    ehem_ctx_destroy(http);
    ehem_ctx_destroy(insecure);
    ehem_ctx_destroy(https);
    return ret;
}

/* `wipe-device [--wait]` — REQ-TOOL-022 (attended-only, REQ-TEST-007). */
static int cmd_wipe_device(const cli_opts *o)
{
    ehem_ctx *ctx = NULL;
    ehem_ctx *probe = NULL;
    hem_wipe_opts wo;
    char http_url[512];
    int ret;

    ret = make_ctx_only(o, &ctx);
    if (ret != 0) {
        return ret;
    }
    /* The post-wipe poll goes over http:// — the TLS material is gone. */
    if (o->wait_back && hem_wipe_http_url(o->url, http_url, sizeof http_url)) {
        ehem_options opts;
        ehem_options_init(&opts);
        if (ehem_ctx_create(http_url, &opts, &probe) != EHEM_OK) {
            probe = NULL;
        }
    }
    memset(&wo, 0, sizeof wo);
    wo.passphrase    = o->passphrase;
    wo.check_firmware = true;   /* after the local checks */
    wo.mobile        = o->mobile != 0;
    wo.factory       = o->factory;
    wo.wait_back     = o->wait_back;
    wo.poll_delay_ms = HEM_WIPE_POLL_DELAY_MS;
    wo.probe         = probe;
    wo.in            = stdin;
    wo.out           = stdout;
    wo.err           = stderr;

    ret = hem_wipe_device_run(ctx, &wo);
    ehem_ctx_destroy(probe);
    ehem_ctx_destroy(ctx);
    return ret;
}

static int cmd_tls_recover(const cli_opts *o)
{
    ehem_ctx *ctx = NULL;
    hem_recover_opts ro;
    int ret;

    ret = make_ctx_only(o, &ctx);
    if (ret != 0) {
        return ret;
    }
    memset(&ro, 0, sizeof ro);
    ro.passphrase   = o->passphrase;
    ro.check_firmware = true;   /* after the local checks */
    ro.mobile       = o->mobile;
    ro.force        = o->force;
    ro.poll_delay_ms = HEM_RECOVER_POLL_DELAY_MS;
    ro.out          = stdout;
    ro.err          = stderr;

    ret = hem_tls_recover_run(ctx, &ro);
    print_cert_notice(ctx);
    ehem_ctx_destroy(ctx);
    return ret;
}

/* `hpke seal|open` — REQ-TOOL-041 / 042. Every local check runs in the core
 * before the firmware check and the login (check_firmware). */
static int cmd_hpke(const cli_opts *o, const char *subcmd, const char *kid)
{
    ehem_ctx *ctx = NULL;
    int ret;

    if (subcmd == NULL || (strcmp(subcmd, "seal") != 0 &&
                           strcmp(subcmd, "open") != 0)) {
        if (subcmd == NULL) {
            fprintf(stderr, "error: 'hpke' needs a subcommand (seal, open)\n");
        } else {
            fprintf(stderr, "error: unknown hpke subcommand '%s'\n", subcmd);
        }
        usage(stderr);
        return 2;
    }
    ret = crypto_url_ok(o, "hpke", subcmd, 0);
    if (ret == 0) {
        ret = make_ctx_only(o, &ctx);
    }
    if (ret != 0) {
        return ret;
    }
    if (strcmp(subcmd, "seal") == 0) {
        hem_hpke_seal_opts so;
        memset(&so, 0, sizeof so);
        so.passphrase = o->passphrase;
        so.mobile     = o->mobile != 0;
        so.kid        = kid;
        so.x25519_kid = o->x25519_kid;
        so.peer_pub   = o->peer_pub;
        so.kem        = o->kem;
        so.kdf        = o->kdf;
        so.aead       = o->aead;
        so.info       = o->info;
        so.aad        = o->aad;
        so.in_path    = o->in_path;
        so.out_path   = o->out_path;
        so.enc_out    = o->enc_out;
        so.ct_out     = o->ct_out;
        so.check_firmware = true;
        ret = hem_hpke_seal_run(ctx, &so);
    } else {
        hem_hpke_open_opts oo;
        memset(&oo, 0, sizeof oo);
        oo.passphrase = o->passphrase;
        oo.mobile     = o->mobile != 0;
        oo.kid        = kid;
        oo.x25519_kid = o->x25519_kid;
        oo.in_path    = o->in_path;
        oo.enc_path   = o->enc_path;
        oo.ct_path    = o->ct_path;
        oo.kdf        = o->kdf;
        oo.aead       = o->aead;
        oo.info       = o->info;
        oo.aad        = o->aad;
        oo.out_path   = o->out_path;
        oo.check_firmware = true;
        ret = hem_hpke_open_run(ctx, &oo);
    }
    print_cert_notice(ctx);           /* stderr: stdout keeps the bytes */
    ehem_ctx_destroy(ctx);
    return ret;
}

/* `xwing pub|encaps|decaps` — REQ-TOOL-044 / 045 / 046. */
static int cmd_xwing(const cli_opts *o, const char *subcmd, const char *kid)
{
    ehem_ctx *ctx = NULL;
    hem_xwing_opts xo;
    int ret;

    if (subcmd == NULL || (strcmp(subcmd, "pub") != 0 &&
                           strcmp(subcmd, "encaps") != 0 &&
                           strcmp(subcmd, "decaps") != 0)) {
        if (subcmd == NULL) {
            fprintf(stderr, "error: 'xwing' needs a subcommand (pub, encaps, "
                            "decaps)\n");
        } else {
            fprintf(stderr, "error: unknown xwing subcommand '%s'\n", subcmd);
        }
        usage(stderr);
        return 2;
    }
    ret = crypto_url_ok(o, "xwing", subcmd, 0);
    if (ret == 0) {
        ret = make_ctx_only(o, &ctx);
    }
    if (ret != 0) {
        return ret;
    }
    memset(&xo, 0, sizeof xo);
    xo.passphrase = o->passphrase;
    xo.mobile     = o->mobile != 0;
    xo.kid        = kid;
    xo.x25519_kid = o->x25519_kid;
    xo.hex        = o->hex != 0;
    xo.raw        = o->raw != 0;
    xo.in_path    = o->in_path;
    xo.out_path   = o->out_path;
    xo.ct_out     = o->ct_out;
    xo.ss_out     = o->ss_out;
    xo.check_firmware = true;
    if (strcmp(subcmd, "pub") == 0) {
        ret = hem_xwing_pub_run(ctx, &xo);
    } else if (strcmp(subcmd, "encaps") == 0) {
        ret = hem_xwing_encaps_run(ctx, &xo);
    } else {
        ret = hem_xwing_decaps_run(ctx, &xo);
    }
    print_cert_notice(ctx);
    ehem_ctx_destroy(ctx);
    return ret;
}

/* `kdf KID` — REQ-TOOL-047. */
static int cmd_kdf(const cli_opts *o, const char *kid)
{
    ehem_ctx *ctx = NULL;
    hem_kdf_opts ko;
    int ret;

    ret = crypto_url_ok(o, "kdf", NULL, 0);
    if (ret == 0) {
        ret = make_ctx_only(o, &ctx);
    }
    if (ret != 0) {
        return ret;
    }
    memset(&ko, 0, sizeof ko);
    ko.passphrase = o->passphrase;
    ko.mobile     = o->mobile != 0;
    ko.kid        = kid;
    ko.alg        = o->alg;
    ko.len        = o->len;
    ko.salt       = o->salt;
    ko.info       = o->info;
    ko.out_path   = o->out_path;
    ko.hex        = o->hex != 0;
    ko.raw        = o->raw != 0;
    ko.check_firmware = true;
    ret = hem_kdf_run(ctx, &ko);
    print_cert_notice(ctx);
    ehem_ctx_destroy(ctx);
    return ret;
}

/* `otp code|verify|derive KID` — REQ-TOOL-048 / 049 / 050. HTTPS only (the
 * device library's /api/crypto and /api/keymgmt routes); every local check
 * runs in the core before the firmware check and the login. */
static int cmd_otp(const cli_opts *o, const char *subcmd, const char *kid)
{
    ehem_ctx *ctx = NULL;
    int ret;

    if (subcmd == NULL || (strcmp(subcmd, "code") != 0 &&
                           strcmp(subcmd, "verify") != 0 &&
                           strcmp(subcmd, "derive") != 0)) {
        if (subcmd == NULL) {
            fprintf(stderr, "error: 'otp' needs a subcommand (code, verify, "
                            "derive)\n");
        } else {
            fprintf(stderr, "error: unknown otp subcommand '%s'\n", subcmd);
        }
        usage(stderr);
        return 2;
    }
    ret = crypto_url_ok(o, "otp", subcmd, 0);
    if (ret == 0) {
        ret = make_ctx_only(o, &ctx);
    }
    if (ret != 0) {
        return ret;
    }
    if (strcmp(subcmd, "derive") == 0) {
        hem_otp_derive_opts d;
        memset(&d, 0, sizeof d);
        d.passphrase = o->passphrase;
        d.mobile     = o->mobile != 0;
        d.kid        = kid;
        d.label      = o->label;
        d.descr      = o->descr;
        d.peer_pub   = o->peer_pub;
        d.peer_kid   = o->peer_kid;
        d.salt       = o->salt;
        d.check_firmware = true;
        ret = hem_otp_derive_run(ctx, &d);
    } else {
        hem_otp_opts p;
        memset(&p, 0, sizeof p);
        p.passphrase = o->passphrase;
        p.mobile     = o->mobile != 0;
        p.kid        = kid;
        p.counter    = o->counter;
        p.time       = o->otp_time;
        p.period     = o->period;
        p.digits     = o->digits;
        p.window     = o->window;
        p.last_step  = o->last_step;
        p.in_path    = o->in_path;
        p.check_firmware = true;
        ret = (strcmp(subcmd, "code") == 0) ? hem_otp_code_run(ctx, &p)
                                            : hem_otp_verify_run(ctx, &p);
    }
    print_cert_notice(ctx);
    ehem_ctx_destroy(ctx);
    return ret;
}

/* `verify KID` — REQ-TOOL-055. HTTPS only; every local check runs in the
 * core before the firmware check and the login. */
static int cmd_verify(const cli_opts *o, const char *kid)
{
    ehem_ctx *ctx = NULL;
    hem_verify_opts vo;
    int ret;

    ret = crypto_url_ok(o, "verify", NULL, 0);
    if (ret == 0) {
        ret = make_ctx_only(o, &ctx);
    }
    if (ret != 0) {
        return ret;
    }
    memset(&vo, 0, sizeof vo);
    vo.passphrase = o->passphrase;
    vo.mobile     = o->mobile != 0;
    vo.kid        = kid;
    vo.alg        = o->alg;
    vo.sig        = o->sig;
    vo.in_path    = o->in_path;
    vo.sigctx     = o->sigctx;
    vo.p1363      = o->p1363 != 0;
    vo.check_firmware = true;
    ret = hem_verify_run(ctx, &vo);
    print_cert_notice(ctx);
    ehem_ctx_destroy(ctx);
    return ret;
}

/* `ecdh KID` — REQ-TOOL-056. */
static int cmd_ecdh(const cli_opts *o, const char *kid)
{
    ehem_ctx *ctx = NULL;
    hem_ecdh_opts eo;
    int ret;

    ret = crypto_url_ok(o, "ecdh", NULL, 0);
    if (ret == 0) {
        ret = make_ctx_only(o, &ctx);
    }
    if (ret != 0) {
        return ret;
    }
    memset(&eo, 0, sizeof eo);
    eo.passphrase = o->passphrase;
    eo.mobile     = o->mobile != 0;
    eo.kid        = kid;
    eo.peer_kid   = o->peer_kid;
    eo.peer_pub   = o->peer_pub;
    eo.hash       = o->hash;
    eo.hkdf       = o->hkdf;
    eo.salt       = o->salt;
    eo.info       = o->info;
    eo.len        = o->len;
    eo.out_path   = o->out_path;
    eo.hex        = o->hex != 0;
    eo.raw        = o->raw != 0;
    eo.check_firmware = true;
    ret = hem_ecdh_run(ctx, &eo);
    print_cert_notice(ctx);
    ehem_ctx_destroy(ctx);
    return ret;
}

/* `mac gen|verify KID` — REQ-TOOL-057 / 058. */
static int cmd_mac(const cli_opts *o, const char *subcmd, const char *kid)
{
    ehem_ctx *ctx = NULL;
    hem_mac_opts mo;
    int ret;

    if (subcmd == NULL || (strcmp(subcmd, "gen") != 0 &&
                           strcmp(subcmd, "verify") != 0)) {
        if (subcmd == NULL) {
            fprintf(stderr, "error: 'mac' needs a subcommand (gen, verify)\n");
        } else {
            fprintf(stderr, "error: unknown mac subcommand '%s'\n", subcmd);
        }
        usage(stderr);
        return 2;
    }
    ret = crypto_url_ok(o, "mac", subcmd, 0);
    if (ret == 0) {
        ret = make_ctx_only(o, &ctx);
    }
    if (ret != 0) {
        return ret;
    }
    memset(&mo, 0, sizeof mo);
    mo.passphrase = o->passphrase;
    mo.mobile     = o->mobile != 0;
    mo.kid        = kid;
    mo.hash       = o->hash;
    mo.peer_kid   = o->peer_kid;
    mo.peer_pub   = o->peer_pub;
    mo.in_path    = o->in_path;
    mo.mac        = o->mac;
    mo.hex        = o->hex != 0;
    mo.raw        = o->raw != 0;
    mo.check_firmware = true;
    ret = (strcmp(subcmd, "gen") == 0) ? hem_mac_gen_run(ctx, &mo)
                                       : hem_mac_verify_run(ctx, &mo);
    if (!(mo.raw && strcmp(subcmd, "gen") == 0)) {
        print_cert_notice(ctx);       /* raw mode keeps stdout bytes-only */
    }
    ehem_ctx_destroy(ctx);
    return ret;
}

/* `cipher encrypt|decrypt|wrap|unwrap KID` - REQ-TOOL-059 .. 063. HTTPS
 * only; every local check runs in the core before the firmware check. */
static int cmd_cipher(const cli_opts *o, const char *subcmd, const char *kid)
{
    ehem_ctx *ctx = NULL;
    hem_cipher_opts co;
    int ret;

    if (subcmd == NULL || (strcmp(subcmd, "encrypt") != 0 &&
                           strcmp(subcmd, "decrypt") != 0 &&
                           strcmp(subcmd, "wrap") != 0 &&
                           strcmp(subcmd, "unwrap") != 0)) {
        if (subcmd == NULL) {
            fprintf(stderr, "error: 'cipher' needs a subcommand (encrypt, "
                            "decrypt, wrap, unwrap)\n");
        } else {
            fprintf(stderr, "error: unknown cipher subcommand '%s'\n", subcmd);
        }
        usage(stderr);
        return 2;
    }
    ret = crypto_url_ok(o, "cipher", subcmd, 0);
    if (ret == 0) {
        ret = make_ctx_only(o, &ctx);
    }
    if (ret != 0) {
        return ret;
    }
    memset(&co, 0, sizeof co);
    co.passphrase = o->passphrase;
    co.mobile     = o->mobile != 0;
    co.kid        = kid;
    co.alg        = o->alg;
    co.peer_kid   = o->peer_kid;
    co.peer_pub   = o->peer_pub;
    co.hkdf_ctx   = o->hkdf_ctx;
    co.salt       = o->salt;
    co.aad        = o->aad;
    co.iv         = o->iv;
    co.tag        = o->tag;
    co.in_path    = o->in_path;
    co.ct_path    = o->ct_path;
    co.out_path   = o->out_path;
    co.hex        = o->hex != 0;
    co.raw        = o->raw != 0;
    co.check_firmware = true;
    if (strcmp(subcmd, "encrypt") == 0) {
        ret = hem_cipher_encrypt_run(ctx, &co);
    } else if (strcmp(subcmd, "decrypt") == 0) {
        ret = hem_cipher_decrypt_run(ctx, &co);
    } else if (strcmp(subcmd, "wrap") == 0) {
        ret = hem_cipher_wrap_run(ctx, &co);
    } else {
        ret = hem_cipher_unwrap_run(ctx, &co);
    }
    print_cert_notice(ctx);           /* stderr: stdout keeps the bytes */
    ehem_ctx_destroy(ctx);
    return ret;
}

/* `attest show|token` - REQ-TOOL-064 / 065. Plain http:// works, except for
 * a token about a key (KID): refused here, before the nonce draw, the
 * firmware check and the login. */
static int cmd_attest(const cli_opts *o, const char *subcmd, const char *kid)
{
    ehem_ctx *ctx = NULL;
    hem_attest_opts ao;
    int ret;

    if (subcmd == NULL || (strcmp(subcmd, "show") != 0 &&
                           strcmp(subcmd, "token") != 0)) {
        if (subcmd == NULL) {
            fprintf(stderr, "error: 'attest' needs a subcommand (show, "
                            "token)\n");
        } else {
            fprintf(stderr, "error: unknown attest subcommand '%s'\n",
                    subcmd);
        }
        usage(stderr);
        return 2;
    }
    if (strcmp(subcmd, "show") == 0 && kid != NULL) {
        fprintf(stderr, "error: unexpected argument '%s'\n", kid);
        usage(stderr);
        return 2;
    }
    if (kid != NULL) {
        ret = crypto_url_ok(o, "attest", "token", 1);
        if (ret != 0) {
            return ret;
        }
    }
    ret = make_ctx_only(o, &ctx);
    if (ret != 0) {
        return ret;
    }
    memset(&ao, 0, sizeof ao);
    ao.passphrase   = o->passphrase;
    ao.mobile       = o->mobile != 0;
    ao.nonce        = o->nonce;
    ao.aud          = o->aud;
    ao.kid          = kid;
    ao.metadata     = o->metadata != 0;
    ao.pop          = o->pop;
    ao.pop_arg_path = o->pop_arg;
    ao.check_firmware = true;
    ret = (strcmp(subcmd, "show") == 0) ? hem_attest_show_run(ctx, &ao)
                                        : hem_attest_token_run(ctx, &ao);
    print_cert_notice(ctx);
    ehem_ctx_destroy(ctx);
    return ret;
}

/* `defrag check|start` — REQ-TOOL-051 / 052. */
static int cmd_defrag(const cli_opts *o, const char *subcmd)
{
    ehem_ctx *ctx = NULL;
    hem_defrag_opts d;
    int ret;

    if (subcmd == NULL || (strcmp(subcmd, "check") != 0 &&
                           strcmp(subcmd, "start") != 0)) {
        if (subcmd == NULL) {
            fprintf(stderr, "error: 'defrag' needs a subcommand (check, "
                            "start)\n");
        } else {
            fprintf(stderr, "error: unknown defrag subcommand '%s'\n", subcmd);
        }
        usage(stderr);
        return 2;
    }
    ret = make_ctx_only(o, &ctx);
    if (ret != 0) {
        return ret;
    }
    memset(&d, 0, sizeof d);
    d.passphrase = o->passphrase;
    d.mobile     = o->mobile != 0;
    d.yes        = o->assume_yes != 0;
    d.wait       = o->wait_back != 0;
    d.check_firmware = true;
    /* --wait: a fresh short-timeout context per probe, as reboot --wait. */
    d.probe      = reboot_probe;
    d.probe_arg  = (void *)o;
    if (strcmp(subcmd, "check") == 0) {
        ret = hem_defrag_check_run(ctx, &d);
    } else {
        ret = hem_defrag_start_run(ctx, &d);
    }
    print_cert_notice(ctx);
    ehem_ctx_destroy(ctx);
    return ret;
}

/* `config` — REQ-TOOL-054. */
static int cmd_config(const cli_opts *o)
{
    ehem_ctx *ctx = NULL;
    hem_config_opts c;
    int ret;

    ret = make_ctx_only(o, &ctx);
    if (ret != 0) {
        return ret;
    }
    memset(&c, 0, sizeof c);
    c.passphrase = o->passphrase;
    c.mobile     = o->mobile != 0;
    c.check_firmware = true;
    ret = hem_config_run(ctx, &c);
    print_cert_notice(ctx);
    ehem_ctx_destroy(ctx);
    return ret;
}

/* `selftest` — REQ-TOOL-013. */
static int cmd_selftest(const cli_opts *o)
{
    ehem_ctx *ctx = NULL;
    hem_selftest_opts so;
    int ret;

    ret = make_ctx_only(o, &ctx);
    if (ret != 0) {
        return ret;
    }
    memset(&so, 0, sizeof so);
    so.passphrase = o->passphrase;
    so.mobile     = o->mobile;
    so.check_firmware = true;   /* after the credential check */
    so.out        = stdout;
    so.err        = stderr;

    ret = hem_selftest_run(ctx, &so);
    print_cert_notice(ctx);
    ehem_ctx_destroy(ctx);
    return ret;
}

/* implements: REQ-TOOL-020 rev 6, REQ-TOOL-021 rev 6, REQ-TOOL-039 rev 2 -
 * the flags removed in 2.0.0, refused on every command while the arguments
 * are parsed (before --help / --version act), in both spellings, the value
 * never read or echoed. */
typedef struct {
    const char *flag;
    const char *replacement;
} removed_flag;

static const removed_flag REMOVED_FLAGS[] = {
    { "--passphrase",
      "set EHEM_PASSPHRASE or let hem-tool ask (hidden prompt), or use "
      "--mobile" },
    { "--master-words",      "set EHEM_MASTER_WORDS or use --master-file FILE" },
    { "--master-secret-hex", "set EHEM_MASTER_SECRET_HEX or use --master-file "
                             "FILE" },
};

static int removed_flag_check(const char *a, FILE *err)
{
    size_t i, n;

    for (i = 0; i < sizeof REMOVED_FLAGS / sizeof REMOVED_FLAGS[0]; i++) {
        n = strlen(REMOVED_FLAGS[i].flag);
        if (strncmp(a, REMOVED_FLAGS[i].flag, n) == 0 &&
            (a[n] == '\0' || a[n] == '=')) {
            fprintf(err, "error: %s was removed in hem-tool 2.0.0 - %s\n",
                    REMOVED_FLAGS[i].flag, REMOVED_FLAGS[i].replacement);
            return 2;
        }
    }
    return 0;
}

int main(int argc, char **argv)
{
    cli_opts o;
    char *url_fixed = NULL;   /* the URL with its scheme lowered (REQ-TOOL-068) */
    const char *cmd = NULL;
    const char *subcmd = NULL;
    const char *arg = NULL;
    int i;
    int ret;

    memset(&o, 0, sizeof o);
    /* o.url stays flag-only; env + default resolve AFTER parsing
     * (hem_tool_resolve_url, REQ-TOOL-017). */
    o.passphrase = getenv("EHEM_PASSPHRASE");
    if (o.passphrase != NULL && o.passphrase[0] == '\0') {
        o.passphrase = NULL;            /* empty = unset: the prompt asks */
    }

    /* Every argv element, before parsing: one eaten as another option's
     * value (`--url --passphrase S`) is refused too, so its secret is
     * never echoed back as a stray positional (REQ-TOOL-020/021/028). */
    for (i = 1; i < argc; i++) {
        if (removed_flag_check(argv[i], stderr) != 0) {
            return 2;                   /* before --help / --version act */
        }
    }

    for (i = 1; i < argc; i++) {
        const char *a = argv[i];
        if (strcmp(a, "--url") == 0 && i + 1 < argc) {
            o.url = argv[++i];
        } else if (strncmp(a, "--url=", 6) == 0) {
            o.url = a + 6;
        } else if (strcmp(a, "--cacert") == 0 && i + 1 < argc) {
            o.cacert = argv[++i];
        } else if (strncmp(a, "--cacert=", 9) == 0) {
            o.cacert = a + 9;
        } else if (strcmp(a, "--mobile") == 0) {
            o.mobile = 1;
        } else if (strcmp(a, "--force") == 0) {
            o.force = 1;
        } else if (strcmp(a, "--all") == 0) {
            o.all = 1;
        } else if (strcmp(a, "--dry-run") == 0) {
            o.dry_run = 1;
        } else if (strcmp(a, "--yes") == 0) {
            o.assume_yes = 1;
        } else if (strcmp(a, "--label-prefix") == 0 && i + 1 < argc) {
            if (o.prefix_count >= MAX_LABEL_PREFIXES) {
                fprintf(stderr, "error: too many --label-prefix (max %d)\n",
                        MAX_LABEL_PREFIXES);
                return 2;
            }
            o.prefixes[o.prefix_count++] = argv[++i];
        } else if (strncmp(a, "--label-prefix=", 15) == 0) {
            if (o.prefix_count >= MAX_LABEL_PREFIXES) {
                fprintf(stderr, "error: too many --label-prefix (max %d)\n",
                        MAX_LABEL_PREFIXES);
                return 2;
            }
            o.prefixes[o.prefix_count++] = a + 15;
        } else if (strcmp(a, "--alg") == 0 && i + 1 < argc) {
            o.alg = argv[++i];
        } else if (strncmp(a, "--alg=", 6) == 0) {
            o.alg = a + 6;
        } else if (strcmp(a, "--in") == 0 && i + 1 < argc) {
            o.in_path = argv[++i];
        } else if (strncmp(a, "--in=", 5) == 0) {
            o.in_path = a + 5;
        } else if (strcmp(a, "--out") == 0 && i + 1 < argc) {
            o.out_path = argv[++i];
        } else if (strncmp(a, "--out=", 6) == 0) {
            o.out_path = a + 6;
        } else if (strcmp(a, "--no-qr") == 0) {
            o.no_qr = 1;
        } else if (strcmp(a, "--scope") == 0 && i + 1 < argc) {
            o.scope = argv[++i];
        } else if (strncmp(a, "--scope=", 8) == 0) {
            o.scope = a + 8;
        } else if (strcmp(a, "--note") == 0 && i + 1 < argc) {
            o.note = argv[++i];
        } else if (strncmp(a, "--note=", 7) == 0) {
            o.note = a + 7;
        } else if (strcmp(a, "--timeout") == 0 && i + 1 < argc) {
            o.timeout_sec = atol(argv[++i]);
        } else if (strncmp(a, "--timeout=", 10) == 0) {
            o.timeout_sec = atol(a + 10);
        } else if (strcmp(a, "--notify-url") == 0 && i + 1 < argc) {
            o.notify_url = argv[++i];
        } else if (strncmp(a, "--notify-url=", 13) == 0) {
            o.notify_url = a + 13;
        } else if (strcmp(a, "--deterministic") == 0) {
            o.deterministic = 1;
        } else if (strcmp(a, "--p1363") == 0) {
            o.p1363 = 1;
        } else if (strcmp(a, "--pubkey") == 0) {
            o.pubkey = 1;
        } else if (strcmp(a, "--factory") == 0) {
            o.factory = 1;
        } else if (strcmp(a, "--challenge") == 0 && i + 1 < argc) {
            o.challenge = argv[++i];
        } else if (strncmp(a, "--challenge=", 12) == 0) {
            o.challenge = a + 12;
        } else if (strcmp(a, "--policy") == 0 && i + 1 < argc) {
            o.policy = argv[++i];
        } else if (strncmp(a, "--policy=", 9) == 0) {
            o.policy = a + 9;
        } else if (strcmp(a, "--master-file") == 0 && i + 1 < argc) {
            o.master_file = argv[++i];
        } else if (strncmp(a, "--master-file=", 14) == 0) {
            o.master_file = a + 14;
        } else if (strcmp(a, "--sigctx") == 0 && i + 1 < argc) {
            o.sigctx = argv[++i];
        } else if (strncmp(a, "--sigctx=", 9) == 0) {
            o.sigctx = a + 9;
        } else if (strcmp(a, "--label") == 0 && i + 1 < argc) {
            o.label = argv[++i];
        } else if (strncmp(a, "--label=", 8) == 0) {
            o.label = a + 8;
        } else if (strcmp(a, "--descr") == 0 && i + 1 < argc) {
            o.descr = argv[++i];
        } else if (strncmp(a, "--descr=", 8) == 0) {
            o.descr = a + 8;
        } else if (strcmp(a, "--mode") == 0 && i + 1 < argc) {
            o.mode = argv[++i];
        } else if (strncmp(a, "--mode=", 7) == 0) {
            o.mode = a + 7;
        } else if (strcmp(a, "--kid") == 0 && i + 1 < argc) {
            ++i;                        /* removed from random in 2.0: the
                                         * REQ-TOOL-039 check names it */
        } else if (strncmp(a, "--kid=", 6) == 0) {
            /* (as above) */
        } else if (strcmp(a, "--x25519-kid") == 0 && i + 1 < argc) {
            o.x25519_kid = argv[++i];
        } else if (strncmp(a, "--x25519-kid=", 13) == 0) {
            o.x25519_kid = a + 13;
        } else if (strcmp(a, "--peer-pub") == 0 && i + 1 < argc) {
            o.peer_pub = argv[++i];
        } else if (strncmp(a, "--peer-pub=", 11) == 0) {
            o.peer_pub = a + 11;
        } else if (strcmp(a, "--kem") == 0 && i + 1 < argc) {
            o.kem = argv[++i];
        } else if (strncmp(a, "--kem=", 6) == 0) {
            o.kem = a + 6;
        } else if (strcmp(a, "--kdf") == 0 && i + 1 < argc) {
            o.kdf = argv[++i];
        } else if (strncmp(a, "--kdf=", 6) == 0) {
            o.kdf = a + 6;
        } else if (strcmp(a, "--aead") == 0 && i + 1 < argc) {
            o.aead = argv[++i];
        } else if (strncmp(a, "--aead=", 7) == 0) {
            o.aead = a + 7;
        } else if (strcmp(a, "--info") == 0 && i + 1 < argc) {
            o.info = argv[++i];
        } else if (strncmp(a, "--info=", 7) == 0) {
            o.info = a + 7;
        } else if (strcmp(a, "--aad") == 0 && i + 1 < argc) {
            o.aad = argv[++i];
        } else if (strncmp(a, "--aad=", 6) == 0) {
            o.aad = a + 6;
        } else if (strcmp(a, "--salt") == 0 && i + 1 < argc) {
            o.salt = argv[++i];
        } else if (strncmp(a, "--salt=", 7) == 0) {
            o.salt = a + 7;
        } else if (strcmp(a, "--len") == 0 && i + 1 < argc) {
            o.len = argv[++i];
        } else if (strncmp(a, "--len=", 6) == 0) {
            o.len = a + 6;
        } else if (strcmp(a, "--enc") == 0 && i + 1 < argc) {
            o.enc_path = argv[++i];
        } else if (strncmp(a, "--enc=", 6) == 0) {
            o.enc_path = a + 6;
        } else if (strcmp(a, "--ct") == 0 && i + 1 < argc) {
            o.ct_path = argv[++i];
        } else if (strncmp(a, "--ct=", 5) == 0) {
            o.ct_path = a + 5;
        } else if (strcmp(a, "--enc-out") == 0 && i + 1 < argc) {
            o.enc_out = argv[++i];
        } else if (strncmp(a, "--enc-out=", 10) == 0) {
            o.enc_out = a + 10;
        } else if (strcmp(a, "--ct-out") == 0 && i + 1 < argc) {
            o.ct_out = argv[++i];
        } else if (strncmp(a, "--ct-out=", 9) == 0) {
            o.ct_out = a + 9;
        } else if (strcmp(a, "--ss-out") == 0 && i + 1 < argc) {
            o.ss_out = argv[++i];
        } else if (strncmp(a, "--ss-out=", 9) == 0) {
            o.ss_out = a + 9;
        } else if (strcmp(a, "--counter") == 0 && i + 1 < argc) {
            o.counter = argv[++i];
        } else if (strncmp(a, "--counter=", 10) == 0) {
            o.counter = a + 10;
        } else if (strcmp(a, "--time") == 0 && i + 1 < argc) {
            o.otp_time = argv[++i];
        } else if (strncmp(a, "--time=", 7) == 0) {
            o.otp_time = a + 7;
        } else if (strcmp(a, "--period") == 0 && i + 1 < argc) {
            o.period = argv[++i];
        } else if (strncmp(a, "--period=", 9) == 0) {
            o.period = a + 9;
        } else if (strcmp(a, "--digits") == 0 && i + 1 < argc) {
            o.digits = argv[++i];
        } else if (strncmp(a, "--digits=", 9) == 0) {
            o.digits = a + 9;
        } else if (strcmp(a, "--window") == 0 && i + 1 < argc) {
            o.window = argv[++i];
        } else if (strncmp(a, "--window=", 9) == 0) {
            o.window = a + 9;
        } else if (strcmp(a, "--last-step") == 0 && i + 1 < argc) {
            o.last_step = argv[++i];
        } else if (strncmp(a, "--last-step=", 12) == 0) {
            o.last_step = a + 12;
        } else if (strcmp(a, "--peer-kid") == 0 && i + 1 < argc) {
            o.peer_kid = argv[++i];
        } else if (strncmp(a, "--peer-kid=", 11) == 0) {
            o.peer_kid = a + 11;
        } else if (strcmp(a, "--sig") == 0 && i + 1 < argc) {
            o.sig = argv[++i];
        } else if (strncmp(a, "--sig=", 6) == 0) {
            o.sig = a + 6;
        } else if (strcmp(a, "--mac") == 0 && i + 1 < argc) {
            o.mac = argv[++i];
        } else if (strncmp(a, "--mac=", 6) == 0) {
            o.mac = a + 6;
        } else if (strcmp(a, "--hash") == 0 && i + 1 < argc) {
            o.hash = argv[++i];
        } else if (strncmp(a, "--hash=", 7) == 0) {
            o.hash = a + 7;
        } else if (strcmp(a, "--hkdf") == 0 && i + 1 < argc) {
            o.hkdf = argv[++i];
        } else if (strncmp(a, "--hkdf=", 7) == 0) {
            o.hkdf = a + 7;
        } else if (strcmp(a, "--hkdf-ctx") == 0 && i + 1 < argc) {
            o.hkdf_ctx = argv[++i];
        } else if (strncmp(a, "--hkdf-ctx=", 11) == 0) {
            o.hkdf_ctx = a + 11;
        } else if (strcmp(a, "--iv") == 0 && i + 1 < argc) {
            o.iv = argv[++i];
        } else if (strncmp(a, "--iv=", 5) == 0) {
            o.iv = a + 5;
        } else if (strcmp(a, "--tag") == 0 && i + 1 < argc) {
            o.tag = argv[++i];
        } else if (strncmp(a, "--tag=", 6) == 0) {
            o.tag = a + 6;
        } else if (strcmp(a, "--aud") == 0 && i + 1 < argc) {
            o.aud = argv[++i];
        } else if (strncmp(a, "--aud=", 6) == 0) {
            o.aud = a + 6;
        } else if (strcmp(a, "--nonce") == 0 && i + 1 < argc) {
            o.nonce = argv[++i];
        } else if (strncmp(a, "--nonce=", 8) == 0) {
            o.nonce = a + 8;
        } else if (strcmp(a, "--metadata") == 0) {
            o.metadata = 1;
        } else if (strcmp(a, "--pop") == 0 && i + 1 < argc) {
            o.pop = argv[++i];
        } else if (strncmp(a, "--pop=", 6) == 0) {
            o.pop = a + 6;
        } else if (strcmp(a, "--pop-arg") == 0 && i + 1 < argc) {
            o.pop_arg = argv[++i];
        } else if (strncmp(a, "--pop-arg=", 10) == 0) {
            o.pop_arg = a + 10;
        } else if (strcmp(a, "--wait") == 0) {
            o.wait_back = 1;
        } else if (strcmp(a, "--user") == 0 && i + 1 < argc) {
            o.user = argv[++i];
        } else if (strncmp(a, "--user=", 7) == 0) {
            o.user = a + 7;
        } else if (strcmp(a, "--email") == 0 && i + 1 < argc) {
            o.email = argv[++i];
        } else if (strncmp(a, "--email=", 8) == 0) {
            o.email = a + 8;
        } else if (strcmp(a, "--hostname") == 0 && i + 1 < argc) {
            o.hostname = argv[++i];
        } else if (strncmp(a, "--hostname=", 11) == 0) {
            o.hostname = a + 11;
        } else if (strcmp(a, "--ip") == 0 && i + 1 < argc) {
            o.ip = argv[++i];
        } else if (strncmp(a, "--ip=", 5) == 0) {
            o.ip = a + 5;
        } else if (strcmp(a, "--origin") == 0 && i + 1 < argc) {
            o.origin = argv[++i];
        } else if (strncmp(a, "--origin=", 9) == 0) {
            o.origin = a + 9;
        } else if (strcmp(a, "--master-generate") == 0) {
            o.master_generate = 1;
        } else if (strcmp(a, "--csr-out") == 0 && i + 1 < argc) {
            o.csr_out = argv[++i];
        } else if (strncmp(a, "--csr-out=", 10) == 0) {
            o.csr_out = a + 10;
        } else if (strcmp(a, "--storage-mode") == 0 && i + 1 < argc) {
            o.storage_mode = atoi(argv[++i]);
            o.storage_mode_set = 1;
        } else if (strncmp(a, "--storage-mode=", 15) == 0) {
            o.storage_mode = atoi(a + 15);
            o.storage_mode_set = 1;
        } else if (strcmp(a, "--disk0-size") == 0 && i + 1 < argc) {
            o.disk0_size = atoll(argv[++i]);
            o.disk0_set = 1;
        } else if (strncmp(a, "--disk0-size=", 13) == 0) {
            o.disk0_size = atoll(a + 13);
            o.disk0_set = 1;
        } else if (strcmp(a, "--ctx") == 0 && i + 1 < argc) {
            o.ctx_id = atoi(argv[++i]);
        } else if (strncmp(a, "--ctx=", 6) == 0) {
            o.ctx_id = atoi(a + 6);
        } else if (strcmp(a, "--dnsd") == 0) {
            o.dnsd = 1;
        } else if (strcmp(a, "--no-trusted-ts") == 0) {
            o.no_trusted_ts = 1;
        } else if (strcmp(a, "--no-trusted-backend") == 0) {
            o.no_trusted_backend = 1;
        } else if (strcmp(a, "--no-allow-keysearch") == 0) {
            o.no_allow_keysearch = 1;
        } else if (strcmp(a, "--gen-csr") == 0) {
            o.gen_csr = 1;
        } else if (strcmp(a, "--reboot") == 0) {
            o.reboot_flag = 1;
        } else if (strcmp(a, "--insecure") == 0) {
            o.insecure = 1;
        } else if (strcmp(a, "--hex") == 0) {
            o.hex = 1;
        } else if (strcmp(a, "--raw") == 0) {
            o.raw = 1;
        } else if (strcmp(a, "-h") == 0 || strcmp(a, "--help") == 0) {
            o.want_help = 1;   /* deferred: per-command help needs the command */
        } else if (strcmp(a, "--version") == 0) {
            o.want_version = 1;
        } else if (a[0] == '-') {
            fprintf(stderr, "error: unknown option '%s'\n", a);
            usage(stderr);
            return 2;
        } else if (cmd == NULL) {
            cmd = a;
        } else if (subcmd == NULL) {
            subcmd = a;                 /* e.g. the `list` in `keys list` */
        } else if (arg == NULL) {
            arg = a;                    /* e.g. the KID in `keys pub KID` */
        } else if (strcmp(cmd, "otp") == 0 && strcmp(subcmd, "verify") == 0) {
            /* implements: REQ-TOOL-049 - the code is a credential: never on
             * the command line (shell history, process list). */
            fprintf(stderr, "error: otp verify reads the code from stdin or "
                            "--in FILE, never from the command line\n");
            return 2;
        } else {
            fprintf(stderr, "error: unexpected argument '%s'\n", a);
            usage(stderr);
            return 2;
        }
        if (a[0] == '-') {
            note_option(&o, a);         /* a known option (unknown ones
                                         * returned above) */
        }
    }

    if (o.cacert != NULL && o.insecure) {
        fprintf(stderr, "error: --cacert and --insecure are mutually exclusive\n");
        return 2;
    }
    /* Everything up to the ehem_global_init() below runs WITHOUT the SDK
     * initialised, so it works on any crypto library (REQ-TOOL-024): the
     * version report and the help pages. */

    /* REQ-TOOL-025: `--version` anywhere (it wins over a command, like
     * --help) or the `version` command spelling. */
    if (o.want_version || (cmd != NULL && strcmp(cmd, "version") == 0)) {
        if (!o.want_version && subcmd != NULL) {
            fprintf(stderr, "error: unexpected argument '%s'\n", subcmd);
            usage(stderr);
            return 2;
        }
        hem_tool_print_version(stdout);
        return 0;
    }

    /* REQ-TOOL-020: `hem-tool help [<command> [<sub>]]` and the deferred
     * `<command> --help` spelling — both render from the registry. */
    if (cmd != NULL && strcmp(cmd, "help") == 0) {
        if (subcmd == NULL) {
            usage(stdout);
            return 0;
        }
        if (hem_help_command(stdout, subcmd, arg) != 0) {
            fprintf(stderr, "error: unknown command '%s%s%s'\n",
                    subcmd, arg != NULL ? " " : "", arg != NULL ? arg : "");
            return 2;
        }
        return 0;
    }
    if (o.want_help) {
        if (cmd == NULL) {
            usage(stdout);
            return 0;
        }
        if (hem_help_command(stdout, cmd, subcmd) != 0) {
            fprintf(stderr, "error: unknown command '%s%s%s'\n",
                    cmd, subcmd != NULL ? " " : "",
                    subcmd != NULL ? subcmd : "");
            return 2;
        }
        return 0;
    }

    /* REQ-TOOL-039: an option the command does not take is a usage error,
     * before any request or prompt (the registry's option lists - the ones
     * the help renders - plus the shared options). A top-level command's
     * second word is a positional argument (sign KID): the bare name first. */
    if (cmd != NULL) {
        const hem_command *oc = hem_registry_find(cmd, NULL);
        const char *names[MAX_SEEN_OPTIONS];
        size_t k;
        if (oc == NULL) {
            oc = hem_registry_find(cmd, subcmd);
        }
        if (o.seen_overflow) {
            fprintf(stderr, "error: more than %d different options on one "
                            "command line\n", MAX_SEEN_OPTIONS);
            return 2;
        }
        for (k = 0; k < o.seen_count; k++) {
            names[k] = o.seen[k];
        }
        if (hem_registry_check_options(oc, names, o.seen_count, stderr) != 0) {
            return 2;
        }
    }

    /* REQ-TOOL-027: `keys types [TYPE]` is local documentation — no SDK
     * initialisation, no URL, no credentials, so it works offline and on any
     * crypto library (REQ-TOOL-024). */
    if (cmd != NULL && strcmp(cmd, "keys") == 0 &&
        subcmd != NULL && strcmp(subcmd, "types") == 0) {
        return hem_keys_types_run(arg, stdout, stderr);
    }

    if (cmd == NULL) {
        usage(stderr);
        return 2;
    }

    /* REQ-TOOL-019 rev 2: the registry's auth class is enforced here, before
     * any traffic — a PASSPHRASE_ONLY command (ext pair, cert-install,
     * tls-recover, wipe-device, recovery) refuses --mobile up front. A
     * top-level command's second word is a positional argument (sign KID),
     * so try the bare name first. A usage error, so it is reported whatever
     * the state of the crypto library. */
    {
        const hem_command *rc_cmd = hem_registry_find(cmd, NULL);
        if (rc_cmd == NULL) {
            rc_cmd = hem_registry_find(cmd, subcmd);
        }
        if (hem_tool_check_auth_class(rc_cmd, o.mobile != 0, stderr) != 0) {
            return 2;
        }
    }

    /* REQ-TOOL-024: the first SDK call of every command — before any other
     * output (the URL notice below included) or traffic. A refused crypto
     * library gets one message and exit 12 here instead of crashing inside
     * the first context; the SDK's own implicit inits are idempotent no-ops
     * after this. */
    ret = hem_tool_global_init(stderr);
    if (ret != 0) {
        return ret;
    }

    /* REQ-TOOL-017: --url > EHEM_URL > the built-in default (with a
     * one-line stderr notice when the default is used). */
    {
        const char *env_url = getenv("EHEM_URL");
        const char *source =
            (o.url != NULL && o.url[0] != '\0') ? "--url"
            : (env_url != NULL && env_url[0] != '\0') ? "EHEM_URL" : NULL;

        o.url = hem_tool_resolve_url(o.url, env_url, stderr);
        /* REQ-TOOL-068: https:// or http:// (any case; lowered here, so
         * every later test of the scheme sees it in lower case), refused
         * with exit 2 before the first context is made. */
        ret = hem_tool_check_url(o.url, source, &url_fixed, stderr);
        if (ret != 0) {
            ehem_global_cleanup();
            return ret;
        }
        if (url_fixed != NULL) {
            o.url = url_fixed;
        }
    }

    /* REQ-TOOL-067: without EHEM_PASSPHRASE a command that needs the
     * passphrase asks for it on the terminal - after its local checks, before
     * its first request (the commands' firmware gate / login). */
    hem_tool_prompt_enable();

    if (strcmp(cmd, "status") == 0) {
        ret = cmd_status(&o);
    } else if (strcmp(cmd, "checkin") == 0) {
        ret = cmd_checkin(&o);
    } else if (strcmp(cmd, "cert-install") == 0) {
        ret = cmd_cert_install(&o);
    } else if (strcmp(cmd, "keys") == 0) {
        ret = cmd_keys(&o, subcmd, arg);
    } else if (strcmp(cmd, "logs") == 0) {
        ret = cmd_logs(&o, subcmd, arg);
    } else if (strcmp(cmd, "ext") == 0) {
        ret = cmd_ext(&o, subcmd);
    } else if (strcmp(cmd, "reboot") == 0) {
        if (subcmd != NULL) {
            fprintf(stderr, "error: unexpected argument '%s'\n", subcmd);
            usage(stderr);
            ret = 2;
        } else {
            ret = cmd_reboot(&o, o.wait_back);
        }
    } else if (strcmp(cmd, "recovery") == 0) {
        if (subcmd != NULL) {
            fprintf(stderr, "error: unexpected argument '%s'\n", subcmd);
            usage(stderr);
            ret = 2;
        } else {
            ret = cmd_recovery(&o);
        }
    } else if (strcmp(cmd, "init-device") == 0) {
        if (subcmd != NULL) {
            fprintf(stderr, "error: unexpected argument '%s'\n", subcmd);
            usage(stderr);
            ret = 2;
        } else {
            ret = cmd_init_device(&o);
        }
    } else if (strcmp(cmd, "init-wizard") == 0) {
        if (subcmd != NULL) {
            fprintf(stderr, "error: unexpected argument '%s'\n", subcmd);
            usage(stderr);
            ret = 2;
        } else {
            ret = cmd_init_wizard(&o);
        }
    } else if (strcmp(cmd, "wipe-device") == 0) {
        if (subcmd != NULL) {
            fprintf(stderr, "error: unexpected argument '%s'\n", subcmd);
            usage(stderr);
            ret = 2;
        } else {
            ret = cmd_wipe_device(&o);
        }
    } else if (strcmp(cmd, "tls-recover") == 0) {
        if (subcmd != NULL) {
            fprintf(stderr, "error: unexpected argument '%s'\n", subcmd);
            usage(stderr);
            ret = 2;
        } else {
            ret = cmd_tls_recover(&o);
        }
    } else if (strcmp(cmd, "selftest") == 0) {
        if (subcmd != NULL) {
            fprintf(stderr, "error: unexpected argument '%s'\n", subcmd);
            usage(stderr);
            ret = 2;
        } else {
            ret = cmd_selftest(&o);
        }
    } else if (strcmp(cmd, "sign") == 0) {
        if (arg != NULL) {
            fprintf(stderr, "error: unexpected argument '%s'\n", arg);
            usage(stderr);
            ret = 2;
        } else {
            ret = cmd_sign(&o, subcmd);   /* subcmd is the KID */
        }
    } else if (strcmp(cmd, "verify") == 0) {
        if (arg != NULL) {
            fprintf(stderr, "error: unexpected argument '%s'\n", arg);
            usage(stderr);
            ret = 2;
        } else {
            ret = cmd_verify(&o, subcmd); /* subcmd is the KID */
        }
    } else if (strcmp(cmd, "ecdh") == 0) {
        if (arg != NULL) {
            fprintf(stderr, "error: unexpected argument '%s'\n", arg);
            usage(stderr);
            ret = 2;
        } else {
            ret = cmd_ecdh(&o, subcmd);   /* subcmd is the KID */
        }
    } else if (strcmp(cmd, "mac") == 0) {
        ret = cmd_mac(&o, subcmd, arg);   /* arg is the KID */
    } else if (strcmp(cmd, "cipher") == 0) {
        ret = cmd_cipher(&o, subcmd, arg); /* arg is the KID */
    } else if (strcmp(cmd, "attest") == 0) {
        ret = cmd_attest(&o, subcmd, arg); /* arg is token's optional KID */
    } else if (strcmp(cmd, "random") == 0) {
        if (arg != NULL) {
            fprintf(stderr, "error: unexpected argument '%s'\n", arg);
            usage(stderr);
            ret = 2;
        } else {
            ret = cmd_random(&o, subcmd); /* subcmd is the byte count N */
        }
    } else if (strcmp(cmd, "hpke") == 0) {
        ret = cmd_hpke(&o, subcmd, arg);  /* arg is the KID */
    } else if (strcmp(cmd, "xwing") == 0) {
        ret = cmd_xwing(&o, subcmd, arg); /* arg is the KID */
    } else if (strcmp(cmd, "kdf") == 0) {
        if (arg != NULL) {
            fprintf(stderr, "error: unexpected argument '%s'\n", arg);
            usage(stderr);
            ret = 2;
        } else {
            ret = cmd_kdf(&o, subcmd);    /* subcmd is the KID */
        }
    } else if (strcmp(cmd, "otp") == 0) {
        ret = cmd_otp(&o, subcmd, arg);   /* arg is the KID */
    } else if (strcmp(cmd, "defrag") == 0) {
        if (arg != NULL) {
            fprintf(stderr, "error: unexpected argument '%s'\n", arg);
            usage(stderr);
            ret = 2;
        } else {
            ret = cmd_defrag(&o, subcmd);
        }
    } else if (strcmp(cmd, "config") == 0) {
        if (subcmd != NULL) {
            fprintf(stderr, "error: unexpected argument '%s'\n", subcmd);
            usage(stderr);
            ret = 2;
        } else {
            ret = cmd_config(&o);
        }
    } else {
        fprintf(stderr, "error: unknown command '%s'\n", cmd);
        usage(stderr);
        ret = 2;
    }

    ehem_global_cleanup();
    free(url_fixed);
    return ret;
}
