/*
 * test_registry.c — the hem-tool command registry, help rendering, and
 * device-URL resolution (hem-tool-core, no network).
 *
 * verifies: REQ-TOOL-017 (resolution precedence flag > env > default;
 *           the one-line stderr notice only when the default is used),
 *           REQ-TOOL-019 (every command carries an auth class; the
 *           grouped listing places each command under its class;
 *           registry completeness — a command without a class/synopsis/
 *           summary/details fails here),
 *           REQ-TOOL-020 (rev 5: per-command help at both family depths
 *           shows only that command's options and its own exit codes plus
 *           the common ones; the top page folds a subcommand family into
 *           one line per auth group, shows no command option, names the
 *           common codes; rev 7: no line cap, every line within 80
 *           columns and ASCII, the common codes one row each;
 *           every family has a summary; unknown names are refused),
 *           REQ-TOOL-024 / REQ-TOOL-025 (the top page's exit-12 row and
 *           the --version usage line),
 *           REQ-TOOL-039 (every documented option and every shared option
 *           is accepted by its command; an option the command does not take
 *           is refused with exit 2 naming the option and the command;
 *           random --kid gets the "removed in hem-tool 2.0" pointer),
 *           REQ-TOOL-041..047 (the crypto commands: bearer class; their
 *           options accepted, a foreign one refused naming it; each page
 *           documents its options, BYTES and SECRET handling, hpke open's
 *           exit 3 and xwing decaps' implicit-rejection warning; the top
 *           page folds hpke / xwing to one line each),
 *           REQ-TOOL-048..052 / 054 (otp code / verify / derive, defrag
 *           check / start, config: bearer class; their options accepted, a
 *           foreign one refused; the pages name the device-clock default,
 *           --time vs --timeout, the seed origins, the derive recipe with
 *           encedo-derive:v1:sha1, the append-only storage, the dry run and
 *           the lock, REBOOTS, the --yes limit, read-only; the exit rows
 *           3 / 4 and 3 / 4 / 5; the top page folds otp / defrag and lists
 *           config),
 *           REQ-TOOL-020 (the final CLI pass: the top page lists every
 *           family and every top-level command, every command has a page;
 *           rev 7: every top-level command on its own line),
 *           REQ-TOOL-020 rev 6 / REQ-TOOL-021 rev 6 / REQ-TOOL-039 rev 2
 *           (--passphrase, --master-words, --master-secret-hex: no row, no
 *           option of any command),
 *           REQ-TOOL-021 rev 7 / REQ-TOOL-028 rev 9 (the init-device page
 *           and --disk0-size row state Encedo Manager's disk0 default; the
 *           init-wizard page names the status read before the confirmation),
 *           REQ-TOOL-028 rev 10 (the wizard's top-page line, like every
 *           line of the page, within 80 columns),
 *           REQ-TOOL-020 rev 7 (the rev 6 compactions are gone: sign and
 *           verify, --cacert FILE and --insecure, --mobile and --timeout SEC
 *           each on their own line; the closing block lists every common
 *           exit code),
 *           REQ-TOOL-055 .. 058 (verify, ecdh, mac gen / verify: bearer
 *           class; their options accepted, a foreign one refused; the pages
 *           name the three --sig / --mac forms, the raw-secret rule, the
 *           bare-secret HMAC key; the exit-3 rows; the top page lists ecdh
 *           and folds mac),
 *           REQ-TOOL-059 .. 066 (cipher encrypt / decrypt / wrap / unwrap,
 *           attest show / token, keys import: bearer class; their options
 *           accepted, a foreign one refused; the pages name CBC not
 *           authenticated, the derivation formulas, the envelope, the
 *           secret outputs, UNVERIFIED and the verifier checks, the raw
 *           public-key form and the same-key exit 16; the exit-3 rows of
 *           decrypt / unwrap; the top page folds cipher / attest and lists
 *           import in the keys line),
 *           REQ-TOOL-068 rev 2 (the commands that refuse http:// are the
 *           table's: the key and crypto commands, attest token only with a
 *           KID, keys types none; a URL without the https:// / http://
 *           scheme, with a misspelt or another scheme, without a host or
 *           with blanks around it is exit 2 naming the source, the reason
 *           and the fix - the host kept, none guessed - then the http://
 *           and the https:// commands from the same table; HTTP:// /
 *           HTTPS:// lowered into a copy)
 */
#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <cmocka.h>

#include "registry.h"

static char *slurp(FILE *f)
{
    long n;
    char *buf;
    assert_int_equal(fseek(f, 0, SEEK_END), 0);
    n = ftell(f);
    assert_true(n >= 0);
    rewind(f);
    buf = malloc((size_t)n + 1);
    assert_non_null(buf);
    assert_int_equal(fread(buf, 1, (size_t)n, f), (size_t)n);
    buf[n] = '\0';
    return buf;
}

static char *render_top(void)
{
    FILE *f = tmpfile();
    char *s;
    assert_non_null(f);
    hem_help_top(f, "test");
    s = slurp(f);
    fclose(f);
    return s;
}

static char *render_cmd(const char *cmd, const char *sub, int expect_rc)
{
    FILE *f = tmpfile();
    char *s;
    assert_non_null(f);
    assert_int_equal(hem_help_command(f, cmd, sub), expect_rc);
    s = slurp(f);
    fclose(f);
    return s;
}

/* REQ-TOOL-020 rev 7: the top page has no line cap; every line fits 80
 * columns and is ASCII (REQ-TOOL-029). Returns the line count. */
static size_t assert_top_fits(const char *top)
{
    size_t lines = 0, col = 0;
    const char *p;
    for (p = top; *p != '\0'; p++) {
        assert_true((unsigned char)*p < 0x80);
        if (*p == '\n') {
            lines++;
            col = 0;
        } else {
            col++;
            assert_true(col <= 80);
        }
    }
    return lines;
}

/* REQ-TOOL-019: registry completeness — every command fully described. */
static void test_registry_complete(void **state)
{
    (void)state;
    size_t n = 0, i;
    const hem_command *cmds = hem_registry_commands(&n);
    assert_non_null(cmds);
    assert_true(n >= 19);   /* the 1.0 command set */
    for (i = 0; i < n; i++) {
        const hem_command *c = &cmds[i];
        assert_non_null(c->name);
        assert_true(c->name[0] != '\0');
        assert_non_null(c->synopsis);
        assert_true(c->synopsis[0] != '\0');
        assert_non_null(c->summary);
        assert_true(c->summary[0] != '\0');
        assert_non_null(c->details);
        assert_true(c->details[0] != '\0');
        /* Explicit membership, not assert_in_range(): that is deprecated in
         * cmocka 2.0 (-Werror breaks the build) and its replacement
         * assert_int_in_range() does not exist in cmocka 1.1.x. */
        assert_true(c->auth == HEM_AUTH_NONE || c->auth == HEM_AUTH_BEARER ||
                    c->auth == HEM_AUTH_PASSPHRASE_ONLY);
        if (c->option_count > 0) {
            assert_non_null(c->options);
        }
    }
}

/* REQ-TOOL-019: the auth classes match what the implementation enforces
 * (behavior pinned in test_tool_auth.c: keys list works with either
 * credential = BEARER; ext pair rejects --mobile = PASSPHRASE_ONLY;
 * status/checkin never log in = NONE). */
static void test_auth_classes(void **state)
{
    (void)state;
    assert_int_equal(hem_registry_find("status", NULL)->auth, HEM_AUTH_NONE);
    assert_int_equal(hem_registry_find("checkin", NULL)->auth, HEM_AUTH_NONE);
    assert_int_equal(hem_registry_find("keys", "list")->auth, HEM_AUTH_BEARER);
    assert_int_equal(hem_registry_find("sign", NULL)->auth, HEM_AUTH_BEARER);
    assert_int_equal(hem_registry_find("ext", "pair")->auth,
                     HEM_AUTH_PASSPHRASE_ONLY);
    /* Exactly the three documented groups exist in the top page, in
     * none → bearer → passphrase-only order. */
    char *top = render_top();
    const char *g1 = strstr(top, "NO credentials");
    const char *g2 = strstr(top, "passphrase or --mobile:");
    const char *g3 = strstr(top, "PASSPHRASE (the device demands sub=\"U\")");
    assert_non_null(g1);
    assert_non_null(g2);
    assert_non_null(g3);
    assert_true(g1 < g2 && g2 < g3);
    /* status sits in the first group; ext pair after the third header. */
    assert_true(strstr(top, "status") > g1);
    assert_true(strstr(g3, "ext pair") != NULL);
    free(top);
}

/* REQ-TOOL-019 rev 2: the trailing "manual recovery" section holds
 * cert-install and tls-recover — and nothing else — after the three auth
 * groups; both are passphrase-only (config writes demand sub U/M, fw
 * api_system.c:1060-1066) while reboot stays mobile-capable (scope-only
 * check); the section is registry DATA. */
static void test_manual_recovery_section(void **state)
{
    (void)state;
    const hem_command *ci = hem_registry_find("cert-install", NULL);
    const hem_command *tr = hem_registry_find("tls-recover", NULL);
    size_t n = 0, i, in_section = 0;
    const hem_command *cmds = hem_registry_commands(&n);

    assert_non_null(ci);
    assert_non_null(tr);
    assert_int_equal(ci->section, HEM_SECTION_MANUAL_RECOVERY);
    assert_int_equal(tr->section, HEM_SECTION_MANUAL_RECOVERY);
    assert_int_equal(ci->auth, HEM_AUTH_PASSPHRASE_ONLY);
    assert_int_equal(tr->auth, HEM_AUTH_PASSPHRASE_ONLY);
    assert_int_equal(hem_registry_find("reboot", NULL)->auth, HEM_AUTH_BEARER);
    assert_int_equal(hem_registry_find("reboot", NULL)->section, HEM_SECTION_MAIN);
    for (i = 0; i < n; i++) {
        in_section += (cmds[i].section == HEM_SECTION_MANUAL_RECOVERY);
    }
    assert_int_equal(in_section, 2);

    char *top = render_top();
    const char *g3 = strstr(top, "PASSPHRASE (the device demands sub=\"U\")");
    const char *g4 = strstr(top, "manual recovery");
    assert_non_null(g3);
    assert_non_null(g4);
    assert_true(g3 < g4);
    /* Listed in the section only: no occurrence before its header. */
    const char *first_ci = strstr(top, "cert-install");
    const char *first_tr = strstr(top, "tls-recover");
    assert_non_null(first_ci);
    assert_non_null(first_tr);
    assert_true(first_ci > g4);
    assert_true(first_tr > g4);
    /* The auth groups still carry their members. */
    assert_true(strstr(top, "reboot") < g4);
    free(top);

    /* Per-command help names the class and the section's reason. */
    char *s = render_cmd("cert-install", NULL, 0);
    assert_non_null(strstr(s, "passphrase only"));
    assert_non_null(strstr(s, "Passphrase-ONLY"));
    /* verifies: REQ-TOOL-020 rev 6 bullet 1 - a login page names the
     * passphrase sources; an auth-none page (keys types) does not. */
    assert_non_null(strstr(s, "\npassphrase: EHEM_PASSPHRASE, else a hidden "
                              "prompt on the terminal\n"));
    free(s);
    s = render_cmd("keys", "list", 0);
    assert_non_null(strstr(s, "\npassphrase: EHEM_PASSPHRASE"));
    free(s);
    s = render_cmd("keys", "types", 0);
    assert_null(strstr(s, "\npassphrase: EHEM_PASSPHRASE"));
    free(s);
}

/* REQ-TOOL-020: the top page carries NO command-specific options; rev 7:
 * no line cap, every line within 80 columns, every shared option and every
 * top-level command on its own line, the common exit codes one row each. */
static void test_top_page_shape(void **state)
{
    (void)state;
    char *top = render_top();
    assert_null(strstr(top, "--sigctx"));   /* sign-only */
    assert_null(strstr(top, "--wait"));     /* reboot-only */
    assert_null(strstr(top, "--label-prefix"));
    assert_non_null(strstr(top, "--mobile"));  /* shared options ARE here */
    /* verifies: REQ-TOOL-020 rev 6 - --passphrase was removed in 2.0.0:
     * no row; the passphrase sources follow the options. */
    assert_null(strstr(top, "--passphrase"));
    assert_null(strstr(top, "DEPRECATED"));
    assert_non_null(strstr(top, "\nconnection/auth options (every "
                                "command):\n"));
    assert_non_null(strstr(top, "\n  (passphrase: EHEM_PASSPHRASE, else a "
                                "hidden prompt on the terminal)\n"));
    assert_non_null(strstr(top, HEM_TOOL_DEFAULT_URL));
    assert_non_null(strstr(top, "help <command>"));
    assert_non_null(strstr(top, "hem-tool --version"));  /* REQ-TOOL-025 */
    /* verifies: REQ-TOOL-020 rev 7 - every shared option on its own line
     * (the rev 6 folds are gone). */
    assert_non_null(strstr(top, "\n  --url URL          device base URL"));
    assert_non_null(strstr(top, "\n  --cacert FILE      verify TLS"));
    assert_non_null(strstr(top, "\n  --insecure         skip TLS"));
    assert_non_null(strstr(top, "\n  --mobile           one push"));
    assert_non_null(strstr(top, "\n  --timeout SEC      with --mobile"));
    assert_null(strstr(top, "--cacert FILE | --insecure"));
    assert_null(strstr(top, "--mobile [--timeout SEC]"));
    /* sign and verify each on their own line in the bearer group. */
    assert_non_null(strstr(top, "\n  sign             sign a message with "
                                "a device key"));
    assert_non_null(strstr(top, "\n  verify           check a signature "
                                "with a device key"));
    assert_null(strstr(top, "sign|verify"));
    /* verifies: REQ-TOOL-020 rev 7, REQ-TOOL-024 / 031 / 032 / 018 - the
     * closing block: every common code one row (the conformance gate
     * compares the rows with conformance/exit-codes.json). */
    assert_null(strstr(top, "exit codes: 12"));
    assert_non_null(strstr(top, "\nexit codes (every command; its own codes: "
                                "hem-tool help <command>):\n"
                                "  0   success\n"
                                "  1   failure - "));
    assert_non_null(strstr(top, "\n  2   usage error - refused before "
                                "anything was sent\n"
                                "  12  the SDK's crypto library"));
    assert_non_null(strstr(top, "\n  13  --mobile: the push was not answered "
                                "in time\n"
                                "  14  --mobile: the push was rejected on the "
                                "phone\n"
                                "  15  device firmware not supported"));
    assert_non_null(strstr(top, "\n  16  the device's state forbids it"));
    assert_null(strstr(top, "--hkdf"));
    assert_null(strstr(top, "--peer-pub"));
    /* verifies: REQ-TOOL-020 rev 8 - the keys / cipher family summaries
     * within 80 columns, the AEAD named in full. */
    assert_non_null(strstr(top, "rm|update - device keys\n"));
    assert_non_null(strstr(top, "wrap|unwrap - AES-CBC/GCM, "
                                "ChaCha20-Poly1305\n"));
    (void)assert_top_fits(top);   /* 80 columns, ASCII; no line cap */
    free(top);
}

/* REQ-TOOL-020 rev 5: a subcommand family is ONE line per auth group (the
 * family name, then `a|b|c - <family summary>`); a member alone in its group
 * keeps its full name there (keys types under none, ext pair under
 * passphrase-only). */
static void test_top_page_folds_families(void **state)
{
    (void)state;
    char *top = render_top();
    const char *g1 = strstr(top, "NO credentials");
    const char *g2 = strstr(top, "passphrase or --mobile:");
    const char *g3 = strstr(top, "PASSPHRASE (the device demands sub=\"U\")");
    const char *k, *l, *e, *kt, *ep;

    assert_non_null(g1);
    assert_non_null(g2);
    assert_non_null(g3);
    k  = strstr(top, "\n  keys             list|pub|gen|import|rm|update - ");
    l  = strstr(top, "\n  logs             list|get|key - ");
    e  = strstr(top, "\n  ext              list|login - ");
    kt = strstr(top, "\n  keys types ");
    ep = strstr(top, "\n  ext pair ");
    assert_non_null(k);
    assert_non_null(l);
    assert_non_null(e);
    assert_non_null(kt);
    assert_non_null(ep);
    assert_true(k > g2 && k < g3);
    assert_true(l > g2 && l < g3);
    assert_true(e > g2 && e < g3);
    assert_true(kt > g1 && kt < g2);
    assert_true(ep > g3);
    /* verifies: REQ-TOOL-019 rev 6 - sign and verify, each on its own
     * line, in the bearer group. */
    {
        const char *sg = strstr(top, "\n  sign             ");
        const char *vf = strstr(top, "\n  verify           ");
        assert_non_null(sg);
        assert_non_null(vf);
        assert_true(sg > g2 && sg < g3);
        assert_true(vf > g2 && vf < g3);
    }
    /* once each; no unfolded member line */
    assert_null(strstr(k + 1, "\n  keys             "));
    assert_null(strstr(top, "keys list"));
    assert_null(strstr(top, "keys rm"));
    assert_null(strstr(top, "logs get"));
    assert_null(strstr(top, "ext list"));
    assert_null(strstr(top, "ext login"));
    free(top);
}

/* REQ-TOOL-020 rev 5: every family has a summary and two or more members;
 * `help <family>` names the summary and lists every member. */
static void test_families(void **state)
{
    (void)state;
    size_t nf = 0, nc = 0, i, j;
    const hem_family *fams = hem_registry_families(&nf);
    const hem_command *cmds = hem_registry_commands(&nc);

    assert_true(nf >= 3);
    for (i = 0; i < nf; i++) {
        size_t members = 0;
        char *page = render_cmd(fams[i].name, NULL, 0);
        assert_non_null(fams[i].summary);
        assert_true(fams[i].summary[0] != '\0');
        assert_non_null(strstr(page, fams[i].summary));
        for (j = 0; j < nc; j++) {
            if (cmds[j].family != NULL &&
                strcmp(cmds[j].family, fams[i].name) == 0) {
                char line[64];
                members++;
                snprintf(line, sizeof line, "  %s %-10s ", cmds[j].family,
                         cmds[j].name);
                assert_non_null(strstr(page, line));
            }
        }
        assert_true(members >= 2);
        free(page);
    }
    /* every command's family is in the table */
    for (j = 0; j < nc; j++) {
        if (cmds[j].family != NULL) {
            int found = 0;
            for (i = 0; i < nf; i++) {
                found |= strcmp(cmds[j].family, fams[i].name) == 0;
            }
            assert_true(found);
        }
    }
}

/* REQ-TOOL-020 rev 5: each page lists the command's own exit codes (the
 * registry rows; the conformance_sync gate compares them with
 * conformance/exit-codes.json) and the common ones. */
static void test_exit_rows(void **state)
{
    (void)state;
    size_t n = 0, i, k;
    const hem_command *cmds = hem_registry_commands(&n);
    char *s;

    for (i = 0; i < n; i++) {
        char *page = render_cmd(cmds[i].family != NULL ? cmds[i].family
                                                       : cmds[i].name,
                                cmds[i].family != NULL ? cmds[i].name : NULL, 0);
        const char *ex = strstr(page, "\nexit codes:\n");
        assert_non_null(ex);
        assert_non_null(strstr(ex, "  common: 0 ok, 1 failure, 2 usage, 12 "
                                   "crypto library, 13/14 mobile,\n"
                                   "          15 firmware below 1.3.0, 16 "
                                   "device busy/state\n"));
        if (cmds[i].exit_count > 0) {
            assert_non_null(cmds[i].exits);
        }
        for (k = 0; k < cmds[i].exit_count; k++) {
            char row[16];
            assert_true(cmds[i].exits[k].code >= 2 && cmds[i].exits[k].code <= 11);
            assert_non_null(cmds[i].exits[k].text);
            snprintf(row, sizeof row, "\n  %-3d ", cmds[i].exits[k].code);
            assert_non_null(strstr(ex, row));
        }
        free(page);
    }

    s = render_cmd("init-device", NULL, 0);
    assert_non_null(strstr(s, "\n  3   the device is already initialised (409"));
    assert_non_null(strstr(s, "\n  4   "));
    assert_non_null(strstr(s, "\n  5   "));
    free(s);
    s = render_cmd("keys", "list", 0);                 /* the common codes only */
    assert_non_null(strstr(s, "\nexit codes:\n  common: "));
    free(s);
    s = render_cmd("ext", "pair", 0);
    assert_non_null(strstr(s, "\n  4   the device refused the pairing (409"));
    free(s);
}

/* Capture hem_registry_check_options' stderr for one command line. */
static int check_opts(const char *cmd, const char *sub, const char *opt,
                      char *buf, size_t cap)
{
    FILE *err = tmpfile();
    const hem_command *c;
    const char *opts[1];
    int rc;
    size_t n;

    assert_non_null(err);
    c = hem_registry_find(cmd, sub);
    opts[0] = opt;
    rc = hem_registry_check_options(c, opts, 1, err);
    rewind(err);
    n = fread(buf, 1, cap - 1, err);
    buf[n] = '\0';
    fclose(err);
    return rc;
}

/* REQ-TOOL-039: the registry's option rows ARE the accepted options. */
static void test_option_check(void **state)
{
    (void)state;
    static const char *const shared[] = {
        "--url", "--cacert", "--insecure", "--mobile",
        "--timeout", "--help", "-h", "--version" };
    size_t n = 0, i, k;
    const hem_command *cmds = hem_registry_commands(&n);
    char buf[512];

    /* Every documented option of every command, and every shared one. */
    for (i = 0; i < n; i++) {
        const char *opts[64];
        size_t no = 0;
        for (k = 0; k < cmds[i].option_count; k++) {
            static char names[64][40];
            size_t len = strcspn(cmds[i].options[k].flag, " ");
            assert_true(len < sizeof names[0]);
            memcpy(names[k], cmds[i].options[k].flag, len);
            names[k][len] = '\0';
            assert_true(hem_registry_accepts(&cmds[i], names[k]));
            opts[no++] = names[k];
        }
        for (k = 0; k < sizeof shared / sizeof shared[0]; k++) {
            assert_true(hem_registry_accepts(&cmds[i], shared[k]));
            opts[no++] = shared[k];
        }
        assert_int_equal(hem_registry_check_options(&cmds[i], opts, no, NULL), 0);
    }

    /* Options a command does not take: exit 2, one line naming both. */
    assert_int_equal(check_opts("keys", "list", "--wait", buf, sizeof buf), 2);
    assert_string_equal(buf, "error: --wait is not an option of 'keys list' - "
                             "see hem-tool help keys list\n");
    assert_int_equal(check_opts("status", NULL, "--label", buf, sizeof buf), 2);
    assert_string_equal(buf, "error: --label is not an option of 'status' - "
                             "see hem-tool help status\n");
    assert_int_equal(check_opts("keys", "types", "--wait", buf, sizeof buf), 2);
    assert_int_equal(check_opts("sign", NULL, "--out", buf, sizeof buf), 2);
    assert_int_equal(check_opts("random", NULL, "--hex", buf, sizeof buf), 2);
    assert_int_equal(check_opts("keys", "pub", "--alg", buf, sizeof buf), 2);
    assert_int_equal(check_opts("reboot", NULL, "--force", buf, sizeof buf), 2);
    assert_int_equal(check_opts("keys", "types", "--url", buf, sizeof buf), 0);

    /* Removed: random --kid points at the change (REQ-TOOL-010). */
    assert_int_equal(check_opts("random", NULL, "--kid", buf, sizeof buf), 2);
    assert_string_equal(buf, "error: --kid is not an option of 'random' - "
                             "removed in hem-tool 2.0: the device random "
                             "needs no key\n");
    assert_int_equal(check_opts("keys", "list", "--kid", buf, sizeof buf), 2);
    assert_null(strstr(buf, "removed"));

    /* init-wizard: init-device's options point at init-device (REQ-TOOL-028). */
    assert_int_equal(check_opts("init-wizard", NULL, "--user", buf, sizeof buf), 2);
    assert_non_null(strstr(buf, "use init-device"));
    assert_int_equal(check_opts("init-wizard", NULL, "--wait", buf, sizeof buf), 2);
    assert_non_null(strstr(buf, "see hem-tool help init-wizard"));

    /* The core-stage options, each on its own command only (REQ-TOOL-034 /
     * 035 / 036, REQ-TOOL-008 / 012 / 021 rev). */
    assert_int_equal(check_opts("keys", "list", "--pubkey", buf, sizeof buf), 0);
    assert_int_equal(check_opts("keys", "pub", "--pubkey", buf, sizeof buf), 2);
    assert_int_equal(check_opts("sign", NULL, "--p1363", buf, sizeof buf), 0);
    assert_int_equal(check_opts("sign", NULL, "--deterministic", buf, sizeof buf), 0);
    assert_int_equal(check_opts("keys", "gen", "--p1363", buf, sizeof buf), 2);
    assert_int_equal(check_opts("logs", "key", "--challenge", buf, sizeof buf), 0);
    assert_int_equal(check_opts("logs", "list", "--challenge", buf, sizeof buf), 2);
    assert_int_equal(check_opts("init-device", NULL, "--policy", buf, sizeof buf), 0);
    assert_int_equal(check_opts("init-device", NULL, "--master-file", buf, sizeof buf), 0);
    /* verifies: REQ-TOOL-039 rev 2 - the removed flags are no option of any
     * command (main.c refuses them first, naming the replacement). */
    assert_int_equal(check_opts("init-device", NULL, "--master-words", buf, sizeof buf), 2);
    assert_int_equal(check_opts("init-device", NULL, "--master-secret-hex", buf, sizeof buf), 2);
    assert_int_equal(check_opts("keys", "list", "--passphrase", buf, sizeof buf), 2);
    assert_int_equal(check_opts("wipe-device", NULL, "--factory", buf, sizeof buf), 0);
    assert_int_equal(check_opts("reboot", NULL, "--factory", buf, sizeof buf), 2);
    /* verifies: REQ-TOOL-028 rev 7 - the wizard points at init-device */
    assert_int_equal(check_opts("init-wizard", NULL, "--policy", buf, sizeof buf), 2);
    assert_non_null(strstr(buf, "use init-device"));
    assert_int_equal(check_opts("init-wizard", NULL, "--master-file", buf, sizeof buf), 2);
    assert_non_null(strstr(buf, "use init-device"));

    /* An unknown command: nothing to check (the dispatch reports it). */
    assert_int_equal(check_opts("nosuch", NULL, "--wait", buf, sizeof buf), 0);
    assert_string_equal(buf, "");
}

/* REQ-TOOL-041..047: the crypto commands in the registry and their pages. */
static void test_crypto_commands(void **state)
{
    static const char *const cmds[][2] = {
        { "hpke", "seal" }, { "hpke", "open" }, { "xwing", "pub" },
        { "xwing", "encaps" }, { "xwing", "decaps" }, { "kdf", NULL } };
    char buf[512], *s, *top;
    const char *p;
    size_t i;
    (void)state;

    for (i = 0; i < sizeof cmds / sizeof cmds[0]; i++) {
        const hem_command *c = hem_registry_find(cmds[i][0], cmds[i][1]);
        assert_non_null(c);
        assert_int_equal(c->auth, HEM_AUTH_BEARER);
        assert_int_equal(c->section, HEM_SECTION_MAIN);
    }

    /* REQ-TOOL-039: the new options on their own commands only. */
    assert_int_equal(check_opts("hpke", "seal", "--peer-pub", buf, sizeof buf), 0);
    assert_int_equal(check_opts("hpke", "seal", "--enc-out", buf, sizeof buf), 0);
    assert_int_equal(check_opts("hpke", "seal", "--enc", buf, sizeof buf), 2);
    assert_int_equal(check_opts("hpke", "open", "--enc", buf, sizeof buf), 0);
    assert_int_equal(check_opts("hpke", "open", "--peer-pub", buf, sizeof buf), 2);
    assert_int_equal(check_opts("hpke", "open", "--kem", buf, sizeof buf), 2);
    assert_int_equal(check_opts("xwing", "pub", "--raw", buf, sizeof buf), 0);
    assert_int_equal(check_opts("xwing", "pub", "--out", buf, sizeof buf), 2);
    assert_int_equal(check_opts("xwing", "encaps", "--ss-out", buf, sizeof buf), 0);
    assert_int_equal(check_opts("xwing", "encaps", "--raw", buf, sizeof buf), 2);
    assert_int_equal(check_opts("xwing", "decaps", "--ss-out", buf, sizeof buf), 2);
    assert_string_equal(buf, "error: --ss-out is not an option of 'xwing "
                             "decaps' - see hem-tool help xwing decaps\n");
    assert_int_equal(check_opts("kdf", NULL, "--salt", buf, sizeof buf), 0);
    assert_int_equal(check_opts("kdf", NULL, "--aead", buf, sizeof buf), 2);
    assert_string_equal(buf, "error: --aead is not an option of 'kdf' - "
                             "see hem-tool help kdf\n");
    assert_int_equal(check_opts("sign", NULL, "--x25519-kid", buf, sizeof buf), 2);

    /* The pages: BYTES once where BYTES are taken; the secret file rule on
     * the four secret outputs; the command-specific facts. */
    s = render_cmd("hpke", "seal", 0);
    p = strstr(s, "BYTES values:");
    assert_non_null(p);
    assert_null(strstr(p + 1, "BYTES values:"));
    assert_non_null(strstr(s, "--peer-pub FILE"));
    assert_non_null(strstr(s, "--x25519-kid KID2"));
    assert_null(strstr(s, "mode 0600"));          /* nothing secret here */
    free(s);
    s = render_cmd("hpke", "open", 0);
    p = strstr(s, "BYTES values:");
    assert_non_null(p);
    assert_null(strstr(p + 1, "BYTES values:"));
    assert_non_null(strstr(s, "SECRET"));
    assert_non_null(strstr(s, "new file only"));
    assert_non_null(strstr(s, "mode 0600"));
    assert_non_null(strstr(s, "3   the message did not open"));
    free(s);
    s = render_cmd("xwing", "pub", 0);
    assert_non_null(strstr(s, "1216"));
    assert_null(strstr(s, "BYTES values:"));
    free(s);
    s = render_cmd("xwing", "encaps", 0);
    assert_non_null(strstr(s, "SECRET"));
    assert_non_null(strstr(s, "--ss-out FILE      write the raw shared secret "
                              "here: new file only"));
    assert_non_null(strstr(s, "mode 0600"));
    free(s);
    s = render_cmd("xwing", "decaps", 0);
    assert_non_null(strstr(s, "SECRET"));
    assert_non_null(strstr(s, "new file only"));
    assert_non_null(strstr(s, "implicit rejection"));
    assert_non_null(strstr(s, "success proves nothing"));
    free(s);
    s = render_cmd("kdf", NULL, 0);
    p = strstr(s, "BYTES values:");
    assert_non_null(p);
    assert_null(strstr(p + 1, "BYTES values:"));
    assert_non_null(strstr(s, "SECRET"));
    assert_non_null(strstr(s, "16..128"));
    assert_non_null(strstr(s, "new file only"));
    free(s);
    s = render_cmd("hpke", NULL, 0);
    assert_non_null(strstr(s, "hpke seal"));
    assert_non_null(strstr(s, "hpke open"));
    free(s);

    /* The top page: one line per family, kdf its own line, 80 columns. */
    top = render_top();
    assert_non_null(strstr(top, "\n  hpke             seal|open - "));
    assert_non_null(strstr(top, "\n  xwing            pub|encaps|decaps - "));
    assert_non_null(strstr(top, "\n  kdf              "));
    assert_null(strstr(top, "hpke seal"));
    assert_null(strstr(top, "xwing decaps"));
    (void)assert_top_fits(top);
    free(top);
}

/* REQ-TOOL-055 .. 058: verify, ecdh, mac gen / verify in the registry. */
static void test_ops1_commands(void **state)
{
    static const char *const cmds[][2] = {
        { "verify", NULL }, { "ecdh", NULL }, { "mac", "gen" },
        { "mac", "verify" } };
    char buf[512], *s, *top;
    size_t i;
    (void)state;

    for (i = 0; i < sizeof cmds / sizeof cmds[0]; i++) {
        const hem_command *c = hem_registry_find(cmds[i][0], cmds[i][1]);
        assert_non_null(c);
        assert_int_equal(c->auth, HEM_AUTH_BEARER);
        assert_int_equal(check_opts(cmds[i][0], cmds[i][1], "--peer-kid", buf,
                                    sizeof buf),
                         strcmp(cmds[i][0], "verify") == 0 ? 2 : 0);
        assert_int_equal(check_opts(cmds[i][0], cmds[i][1], "--aead", buf,
                                    sizeof buf), 2);
        assert_non_null(strstr(buf, "--aead is not an option"));
        s = render_cmd(cmds[i][0], cmds[i][1], 0);
        assert_non_null(strstr(s, "HTTPS only"));
        free(s);
    }
    assert_int_equal(check_opts("verify", NULL, "--sig", buf, sizeof buf), 0);
    assert_int_equal(check_opts("verify", NULL, "--p1363", buf, sizeof buf), 0);
    assert_int_equal(check_opts("verify", NULL, "--deterministic", buf,
                                sizeof buf), 2);
    assert_int_equal(check_opts("sign", NULL, "--sig", buf, sizeof buf), 2);
    assert_int_equal(check_opts("ecdh", NULL, "--hkdf", buf, sizeof buf), 0);
    assert_int_equal(check_opts("ecdh", NULL, "--out", buf, sizeof buf), 0);
    assert_int_equal(check_opts("ecdh", NULL, "--in", buf, sizeof buf), 2);
    assert_int_equal(check_opts("mac", "gen", "--mac", buf, sizeof buf), 2);
    assert_int_equal(check_opts("mac", "gen", "--out", buf, sizeof buf), 2);
    assert_int_equal(check_opts("mac", "verify", "--mac", buf, sizeof buf), 0);
    assert_int_equal(check_opts("mac", "verify", "--hex", buf, sizeof buf), 2);
    assert_int_equal(check_opts("kdf", NULL, "--hash", buf, sizeof buf), 2);

    s = render_cmd("verify", NULL, 0);
    assert_non_null(strstr(s, "b64:\"$(cat s.txt)\""));
    assert_non_null(strstr(s, "hex:<sign --hex>"));
    assert_non_null(strstr(s, "file:<the sign --raw file>"));
    assert_non_null(strstr(s, "--p1363"));
    assert_non_null(strstr(s, "\n  3   the signature is not valid"));
    assert_non_null(strstr(s, "BYTES values:"));
    free(s);
    s = render_cmd("ecdh", NULL, 0);
    assert_non_null(strstr(s, "raw_ecdh_enabled"));
    assert_non_null(strstr(s, "--mode ECDH_RAW"));
    assert_non_null(strstr(s, "SECRET"));
    assert_non_null(strstr(s, "new file only"));
    assert_non_null(strstr(s, "\n  3   the device refused the raw shared "
                              "secret"));
    free(s);
    s = render_cmd("mac", "gen", 0);
    assert_non_null(strstr(s, "BARE"));
    assert_non_null(strstr(s, "406"));
    assert_non_null(strstr(s, "\nexit codes:\n  common: "));
    free(s);
    s = render_cmd("mac", "verify", 0);
    assert_non_null(strstr(s, "constant time"));
    assert_non_null(strstr(s, "\n  3   the MAC does not match"));
    free(s);
    s = render_cmd("mac", NULL, 0);
    assert_non_null(strstr(s, "mac gen"));
    assert_non_null(strstr(s, "mac verify"));
    free(s);
    s = render_cmd("sign", NULL, 0);      /* its own page, not verify's */
    assert_non_null(strstr(s, "hem-tool sign - sign a message"));
    assert_null(strstr(s, "--sig BYTES"));
    free(s);

    top = render_top();
    assert_non_null(strstr(top, "\n  ecdh             ECDH with a device "
                                "key"));
    assert_non_null(strstr(top, "\n  mac              gen|verify - HMAC "));
    assert_null(strstr(top, "mac gen"));
    free(top);
}

/* REQ-TOOL-059 .. 066: cipher, attest and keys import in the registry. */
static void test_ops2_commands(void **state)
{
    static const char *const cmds[][2] = {
        { "cipher", "encrypt" }, { "cipher", "decrypt" }, { "cipher", "wrap" },
        { "cipher", "unwrap" }, { "attest", "show" }, { "attest", "token" },
        { "keys", "import" } };
    char buf[512], *s, *top;
    size_t i;
    (void)state;

    for (i = 0; i < sizeof cmds / sizeof cmds[0]; i++) {
        const hem_command *c = hem_registry_find(cmds[i][0], cmds[i][1]);
        assert_non_null(c);
        assert_int_equal(c->auth, HEM_AUTH_BEARER);
        assert_int_equal(check_opts(cmds[i][0], cmds[i][1], "--aead", buf,
                                    sizeof buf), 2);
        assert_non_null(strstr(buf, "--aead is not an option"));
        assert_int_equal(check_opts(cmds[i][0], cmds[i][1], "--peer-kid", buf,
                                    sizeof buf),
                         strcmp(cmds[i][0], "cipher") == 0 ? 0 : 2);
        assert_int_equal(check_opts(cmds[i][0], cmds[i][1], "--hkdf-ctx", buf,
                                    sizeof buf),
                         strcmp(cmds[i][0], "cipher") == 0 ? 0 : 2);
    }
    assert_int_equal(check_opts("cipher", "encrypt", "--alg", buf, sizeof buf), 0);
    assert_int_equal(check_opts("cipher", "encrypt", "--aad", buf, sizeof buf), 0);
    assert_int_equal(check_opts("cipher", "encrypt", "--iv", buf, sizeof buf), 2);
    assert_int_equal(check_opts("cipher", "encrypt", "--hex", buf, sizeof buf), 2);
    assert_int_equal(check_opts("cipher", "decrypt", "--ct", buf, sizeof buf), 0);
    assert_int_equal(check_opts("cipher", "decrypt", "--tag", buf, sizeof buf), 0);
    assert_int_equal(check_opts("cipher", "wrap", "--iv", buf, sizeof buf), 0);
    assert_int_equal(check_opts("cipher", "wrap", "--aad", buf, sizeof buf), 2);
    assert_int_equal(check_opts("cipher", "wrap", "--tag", buf, sizeof buf), 2);
    assert_int_equal(check_opts("cipher", "unwrap", "--raw", buf, sizeof buf), 0);
    assert_int_equal(check_opts("attest", "show", "--nonce", buf, sizeof buf), 0);
    assert_int_equal(check_opts("attest", "show", "--aud", buf, sizeof buf), 2);
    assert_int_equal(check_opts("attest", "token", "--aud", buf, sizeof buf), 0);
    assert_int_equal(check_opts("attest", "token", "--pop-arg", buf, sizeof buf), 0);
    assert_int_equal(check_opts("attest", "token", "--metadata", buf, sizeof buf), 0);
    assert_int_equal(check_opts("keys", "import", "--mode", buf, sizeof buf), 0);
    assert_int_equal(check_opts("keys", "import", "--in", buf, sizeof buf), 0);
    assert_int_equal(check_opts("keys", "gen", "--in", buf, sizeof buf), 2);

    s = render_cmd("cipher", "encrypt", 0);
    assert_non_null(strstr(s, "CBC is NOT authenticated"));
    assert_non_null(strstr(s, "\"encedo-encrypt:v1:<alg in lower case>:\""));
    assert_non_null(strstr(s, "format: hem-tool-cipher-v1"));
    assert_non_null(strstr(s, "HTTPS only"));
    assert_non_null(strstr(s, "\nexit codes:\n  common: "));
    free(s);
    s = render_cmd("cipher", "decrypt", 0);
    assert_non_null(strstr(s, "SECRET"));
    assert_non_null(strstr(s, "new file only"));
    assert_non_null(strstr(s, "\n  3   the ciphertext did not decrypt"));
    free(s);
    s = render_cmd("cipher", "wrap", 0);
    assert_non_null(strstr(s, "\"encedo-wrap:v1:aes<bits>:\""));
    assert_non_null(strstr(s, "A6A6A6A6A6A6A6A6"));
    free(s);
    s = render_cmd("cipher", "unwrap", 0);
    assert_non_null(strstr(s, "\n  3   the RFC 3394 integrity check failed"));
    assert_non_null(strstr(s, "keep that line's line end"));
    free(s);
    s = render_cmd("cipher", NULL, 0);
    assert_non_null(strstr(s, "cipher encrypt"));
    assert_non_null(strstr(s, "cipher unwrap"));
    free(s);
    s = render_cmd("attest", "show", 0);
    assert_non_null(strstr(s, "UNVERIFIED"));
    assert_non_null(strstr(s, "no verification helper"));
    assert_non_null(strstr(s, "What a verifier checks"));
    assert_non_null(strstr(s, "replayed"));
    free(s);
    s = render_cmd("attest", "token", 0);
    assert_non_null(strstr(s, "UNVERIFIED"));
    assert_non_null(strstr(s, "exp = iat + 300"));
    assert_non_null(strstr(s, "proves freshness to nobody else"));
    free(s);
    s = render_cmd("keys", "import", 0);
    assert_non_null(strstr(s, "no private-key or symmetric-key import"));
    assert_non_null(strstr(s, "keys pub --raw"));
    assert_non_null(strstr(s, "exit 16"));
    free(s);

    top = render_top();
    assert_non_null(strstr(top, "\n  cipher           encrypt|decrypt|wrap|"
                                "unwrap - "));
    assert_non_null(strstr(top, "\n  attest           show|token - "));
    assert_non_null(strstr(top, "UNVERIFIED"));
    assert_null(strstr(top, "keys import"));
    assert_null(strstr(top, "cipher wrap"));
    (void)assert_top_fits(top);             /* REQ-TOOL-020 rev 7 */
    free(top);
}

/* REQ-TOOL-048..052 / 054: the OTP and system commands in the registry. */
static void test_otpsys_commands(void **state)
{
    static const char *const cmds[][2] = {
        { "otp", "code" }, { "otp", "verify" }, { "otp", "derive" },
        { "defrag", "check" }, { "defrag", "start" }, { "config", NULL } };
    char buf[512], *s, *top;
    const char *p;
    size_t i;
    (void)state;

    for (i = 0; i < sizeof cmds / sizeof cmds[0]; i++) {
        const hem_command *c = hem_registry_find(cmds[i][0], cmds[i][1]);
        assert_non_null(c);
        assert_int_equal(c->auth, HEM_AUTH_BEARER);
        assert_int_equal(c->section, HEM_SECTION_MAIN);
    }

    /* REQ-TOOL-039 on the new commands. */
    assert_int_equal(check_opts("otp", "code", "--counter", buf, sizeof buf), 0);
    assert_int_equal(check_opts("otp", "code", "--time", buf, sizeof buf), 0);
    assert_int_equal(check_opts("otp", "code", "--timeout", buf, sizeof buf), 0);
    assert_int_equal(check_opts("otp", "code", "--window", buf, sizeof buf), 2);
    assert_string_equal(buf, "error: --window is not an option of 'otp "
                             "code' - see hem-tool help otp code\n");
    assert_int_equal(check_opts("otp", "code", "--in", buf, sizeof buf), 2);
    assert_int_equal(check_opts("otp", "verify", "--window", buf, sizeof buf), 0);
    assert_int_equal(check_opts("otp", "verify", "--last-step", buf, sizeof buf), 0);
    assert_int_equal(check_opts("otp", "verify", "--in", buf, sizeof buf), 0);
    assert_int_equal(check_opts("otp", "verify", "--label", buf, sizeof buf), 2);
    assert_int_equal(check_opts("otp", "derive", "--peer-kid", buf, sizeof buf), 0);
    assert_int_equal(check_opts("otp", "derive", "--peer-pub", buf, sizeof buf), 0);
    assert_int_equal(check_opts("otp", "derive", "--salt", buf, sizeof buf), 0);
    assert_int_equal(check_opts("otp", "derive", "--counter", buf, sizeof buf), 2);
    assert_int_equal(check_opts("otp", "derive", "--mode", buf, sizeof buf), 2);
    assert_int_equal(check_opts("defrag", "start", "--yes", buf, sizeof buf), 0);
    assert_int_equal(check_opts("defrag", "start", "--wait", buf, sizeof buf), 0);
    assert_int_equal(check_opts("defrag", "check", "--yes", buf, sizeof buf), 2);
    assert_string_equal(buf, "error: --yes is not an option of 'defrag "
                             "check' - see hem-tool help defrag check\n");
    assert_int_equal(check_opts("config", NULL, "--hostname", buf, sizeof buf), 2);
    assert_int_equal(check_opts("kdf", NULL, "--peer-kid", buf, sizeof buf), 2);

    s = render_cmd("otp", "code", 0);
    assert_non_null(strstr(s, "device clock"));
    assert_non_null(strstr(s, "--timeout"));
    assert_non_null(strstr(s, "otp derive"));
    assert_non_null(strstr(s, "keys gen SHA1"));
    assert_non_null(strstr(s, "2^31"));
    assert_non_null(strstr(s, "\nexit codes:\n  common: "));
    free(s);
    s = render_cmd("otp", "verify", 0);
    assert_non_null(strstr(s, "stdin"));
    assert_non_null(strstr(s, "never from"));
    assert_non_null(strstr(s, "--last-step"));
    assert_non_null(strstr(s, "\n  3   the code does not match"));
    assert_non_null(strstr(s, "\n  4   --last-step"));
    free(s);
    s = render_cmd("otp", "derive", 0);
    assert_non_null(strstr(s, "HKDF-SHA512"));
    assert_non_null(strstr(s, "encedo-derive:v1:sha1"));
    assert_non_null(strstr(s, "SHA-1(seed)"));
    assert_non_null(strstr(s, "keys gen SHA1"));
    assert_non_null(strstr(s, "otpauth://"));
    p = strstr(s, "BYTES values:");
    assert_non_null(p);
    assert_null(strstr(p + 1, "BYTES values:"));
    free(s);
    s = render_cmd("defrag", "check", 0);
    assert_non_null(strstr(s, "append-only"));
    assert_non_null(strstr(s, "dry run"));
    assert_non_null(strstr(s, "lock"));
    assert_non_null(strstr(s, "defrag start"));
    assert_non_null(strstr(s, "\n  3   the report shows a key-storage fault"));
    free(s);
    s = render_cmd("defrag", "start", 0);
    assert_non_null(strstr(s, "REBOOTS"));
    assert_non_null(strstr(s, "every user"));
    assert_non_null(strstr(s, "session token"));
    assert_non_null(strstr(s, "KID"));
    assert_non_null(strstr(s, "lost for good"));
    assert_non_null(strstr(s, "locks the key"));
    assert_non_null(strstr(s, "NOT the typed hostname"));
    assert_non_null(strstr(s, "\n  3   declined"));
    assert_non_null(strstr(s, "\n  4   --wait"));
    assert_non_null(strstr(s, "\n  5   --wait"));
    free(s);
    s = render_cmd("config", NULL, 0);
    assert_non_null(strstr(s, "Read-only"));
    assert_non_null(strstr(s, "policy"));
    free(s);
    s = render_cmd("otp", NULL, 0);
    assert_non_null(strstr(s, "otp code"));
    assert_non_null(strstr(s, "otp verify"));
    assert_non_null(strstr(s, "otp derive"));
    free(s);

    top = render_top();
    assert_non_null(strstr(top, "\n  otp              code|verify|derive - "));
    assert_non_null(strstr(top, "\n  defrag           check|start - "));
    assert_non_null(strstr(top, "(start REBOOTS)"));
    assert_non_null(strstr(top, "\n  config           "));
    assert_null(strstr(top, "otp code"));
    assert_null(strstr(top, "defrag check"));
    free(top);
}

/* REQ-TOOL-020 (the final CLI pass): the top page names every family and
 * every top-level command - nothing is reachable only by knowing its name -
 * and every command renders its own page; every line within 80 columns. */
static void test_top_page_lists_everything(void **state)
{
    size_t nf = 0, nc = 0, i;
    const hem_family *fams = hem_registry_families(&nf);
    const hem_command *cmds = hem_registry_commands(&nc);
    char *top = render_top();
    const char *p;
    (void)state;

    for (i = 0; i < nf; i++) {
        char line[40];
        snprintf(line, sizeof line, "\n  %-16s ", fams[i].name);
        p = strstr(top, line);
        if (p == NULL) {
            /* a family with one member in a group shows "fam sub" there */
            snprintf(line, sizeof line, "\n  %s ", fams[i].name);
            p = strstr(top, line);
        }
        assert_non_null(p);
    }
    for (i = 0; i < nc; i++) {
        char *page;
        if (cmds[i].family == NULL) {
            /* REQ-TOOL-020 rev 7: its own line (no shared lines). */
            char line[40];
            snprintf(line, sizeof line, "\n  %-16s ", cmds[i].name);
            assert_non_null(strstr(top, line));
        }
        page = render_cmd(cmds[i].family != NULL ? cmds[i].family
                                                 : cmds[i].name,
                          cmds[i].family != NULL ? cmds[i].name : NULL, 0);
        assert_non_null(strstr(page, "usage: hem-tool [options] "));
        assert_non_null(strstr(page, cmds[i].synopsis));
        free(page);
    }
    (void)assert_top_fits(top);
    free(top);
}

/* REQ-TOOL-020: per-command help shows only that command's options, at
 * both family depths; unknown names refused. */
static void test_per_command_help(void **state)
{
    (void)state;
    char *s;

    s = render_cmd("sign", NULL, 0);
    assert_non_null(strstr(s, "--sigctx"));
    assert_non_null(strstr(s, "any bearer"));
    assert_null(strstr(s, "--wait"));
    free(s);

    s = render_cmd("reboot", NULL, 0);
    assert_non_null(strstr(s, "--wait"));
    assert_null(strstr(s, "--sigctx"));
    free(s);

    /* Family summary at depth 1, command help at depth 2. */
    s = render_cmd("keys", NULL, 0);
    assert_non_null(strstr(s, "keys rm"));
    assert_non_null(strstr(s, "subcommands"));
    free(s);

    s = render_cmd("keys", "rm", 0);
    assert_non_null(strstr(s, "--label-prefix"));
    assert_non_null(strstr(s, "YES"));
    free(s);

    s = render_cmd("ext", "pair", 0);
    assert_non_null(strstr(s, "passphrase only"));
    free(s);

    /* The core-stage help texts. */
    s = render_cmd("sign", NULL, 0);
    assert_non_null(strstr(s, "--p1363"));
    assert_non_null(strstr(s, "--deterministic"));
    assert_non_null(strstr(s, "ML-DSA"));
    free(s);
    s = render_cmd("random", NULL, 0);
    assert_non_null(strstr(s, "1..8192"));
    free(s);
    s = render_cmd("logs", "key", 0);
    assert_non_null(strstr(s, "--challenge HEX"));
    assert_non_null(strstr(s, "3   the device's proof"));
    free(s);
    s = render_cmd("init-device", NULL, 0);
    assert_non_null(strstr(s, "--policy LIST"));
    assert_non_null(strstr(s, "--master-file FILE"));
    /* verifies: REQ-TOOL-021 rev 6 - neither removed flag is listed.
     * verifies: REQ-TOOL-021 rev 7 - the disk0 default is Encedo Manager's
     * (a quarter of the card, whole GiB; hem-tool's fallback 8388608
     * when the size is unknown or under 2 GiB), on the option row and the
     * page. */
    assert_null(strstr(s, "--master-words"));
    assert_null(strstr(s, "--master-secret-hex"));
    assert_null(strstr(s, "DEPRECATED"));
    assert_non_null(strstr(s, "asked twice, hidden"));
    assert_non_null(strstr(s, "512-byte SECTORS"));
    assert_non_null(strstr(s, "(default: Encedo Manager's - a quarter of "
                              "the card the status reports, in whole GiB; "
                              "else hem-tool's fallback 8388608 = 4 GiB: "
                              "card size unknown or under 2 GiB)"));
    assert_non_null(strstr(s, "a quarter of the card a status read reports"));
    assert_non_null(strstr(s, "with the card size unknown or under 2 GiB, "
                              "hem-tool's\nfallback 8388608 sectors "
                              "(4 GiB)"));
    assert_null(strstr(s, "hem-tool's value"));
    assert_non_null(strstr(s, "tls-recover"));
    free(s);
    s = render_cmd("init-wizard", NULL, 0);
    assert_non_null(strstr(s, "firmware check and a status read"));
    free(s);
    s = render_cmd("wipe-device", NULL, 0);
    assert_non_null(strstr(s, "--factory"));
    free(s);
    s = render_cmd("keys", "list", 0);
    assert_non_null(strstr(s, "--pubkey"));
    assert_non_null(strstr(s, "pubkey_in_list"));
    free(s);
    s = render_cmd("keys", "update", 0);
    assert_non_null(strstr(s, "[--label LABEL] [--descr STR]"));
    free(s);

    /* Unknown command / subcommand → -1 (main.c exits 2 on that). */
    s = render_cmd("nosuch", NULL, -1);
    free(s);
    s = render_cmd("keys", "nosuch", -1);
    free(s);
}

/* REQ-TOOL-017: precedence + the notice fires only for the default. */
static void test_url_resolution(void **state)
{
    (void)state;
    FILE *err = tmpfile();
    char *msg;
    assert_non_null(err);

    assert_string_equal(hem_tool_resolve_url("https://a", "https://b", err),
                        "https://a");
    assert_string_equal(hem_tool_resolve_url(NULL, "https://b", err),
                        "https://b");
    assert_string_equal(hem_tool_resolve_url("", "https://b", err),
                        "https://b");
    msg = slurp(err);
    assert_string_equal(msg, "");   /* explicit sources → NO notice */
    free(msg);

    assert_string_equal(hem_tool_resolve_url(NULL, NULL, err),
                        HEM_TOOL_DEFAULT_URL);
    msg = slurp(err);
    assert_non_null(strstr(msg, HEM_TOOL_DEFAULT_URL));
    assert_non_null(strstr(msg, "notice"));
    free(msg);

    fclose(err);
}

/* REQ-TOOL-068: the one table of the commands that refuse http:// - the
 * set of DECISIONS item 29 (accepted 2026-12-13). */
static void test_https_only_commands(void **state)
{
    static const char *const https_only[][2] = {
        { "keys", "list" }, { "keys", "pub" }, { "keys", "gen" },
        { "keys", "import" }, { "keys", "rm" }, { "keys", "update" },
        { "sign", NULL }, { "verify", NULL }, { "random", NULL },
        { "ecdh", NULL }, { "kdf", NULL }, { "ext", "list" },
        { "mac", "gen" }, { "mac", "verify" },
        { "cipher", "encrypt" }, { "cipher", "decrypt" },
        { "cipher", "wrap" }, { "cipher", "unwrap" },
        { "hpke", "seal" }, { "hpke", "open" },
        { "xwing", "pub" }, { "xwing", "encaps" }, { "xwing", "decaps" },
        { "otp", "code" }, { "otp", "verify" }, { "otp", "derive" } };
    static const char *const http_ok[] = { "status", "checkin", "config",
        "init-device", "init-wizard", "tls-recover", "recovery",
        "wipe-device", "cert-install", "reboot", "selftest" };
    size_t nc = 0, i, k, n_https = 0;
    const hem_command *cmds = hem_registry_commands(&nc);
    (void)state;

    for (i = 0; i < sizeof https_only / sizeof https_only[0]; i++) {
        const hem_command *c = hem_registry_find(https_only[i][0],
                                                 https_only[i][1]);
        assert_non_null(c);
        assert_true(hem_registry_needs_https(c, 0));
        assert_true(hem_registry_needs_https(c, 1));
    }
    /* attest token: only with a KID; attest show never. */
    assert_false(hem_registry_needs_https(hem_registry_find("attest", "token"),
                                          0));
    assert_true(hem_registry_needs_https(hem_registry_find("attest", "token"),
                                         1));
    assert_false(hem_registry_needs_https(hem_registry_find("attest", "show"),
                                          1));
    assert_false(hem_registry_needs_https(hem_registry_find("keys", "types"),
                                          0));
    assert_true(hem_registry_needs_https(NULL, 0));   /* fail closed */
    /* Nothing else refuses http://. */
    for (k = 0; k < nc; k++) {
        if (hem_registry_needs_https(&cmds[k], 0)) {
            n_https++;
        }
    }
    assert_int_equal((int)n_https,
                     (int)(sizeof https_only / sizeof https_only[0]));
    for (k = 0; k < sizeof http_ok / sizeof http_ok[0]; k++) {
        const hem_command *c = hem_registry_find(http_ok[k], NULL);
        assert_non_null(c);
        assert_false(hem_registry_needs_https(c, 0));
    }
    assert_false(hem_registry_needs_https(hem_registry_find("defrag", "check"),
                                          0));
    assert_false(hem_registry_needs_https(hem_registry_find("logs", "get"), 0));
    assert_false(hem_registry_needs_https(hem_registry_find("ext", "pair"), 0));
}

/* REQ-TOOL-068: hem_tool_check_url - the scheme check, its message and the
 * lowered copy. */
static char *check_url(const char *url, const char *source, int want,
                       char **fixed)
{
    FILE *err = tmpfile();
    char *msg;
    assert_non_null(err);
    assert_int_equal(hem_tool_check_url(url, source, fixed, err), want);
    msg = slurp(err);
    fclose(err);
    return msg;
}

static void test_url_scheme(void **state)
{
    char *msg, *fixed = (char *)"unset";
    const char *p;
    (void)state;

    /* Correct URLs pass silently, nothing copied. */
    msg = check_url("https://prod.ence.do", "--url", 0, &fixed);
    assert_string_equal(msg, "");
    assert_null(fixed);
    free(msg);
    msg = check_url("http://192.168.7.1", "EHEM_URL", 0, &fixed);
    assert_string_equal(msg, "");
    assert_null(fixed);
    free(msg);
    msg = check_url(HEM_TOOL_DEFAULT_URL, NULL, 0, &fixed);
    assert_string_equal(msg, "");
    free(msg);

    /* The scheme in another case: accepted, lowered into a copy. */
    msg = check_url("HTTPS://Prod.ence.do/x", "--url", 0, &fixed);
    assert_string_equal(msg, "");
    assert_non_null(fixed);
    assert_string_equal(fixed, "https://Prod.ence.do/x");
    free(fixed);
    free(msg);
    msg = check_url("Http://h", "EHEM_URL", 0, &fixed);
    assert_string_equal(fixed, "http://h");
    free(fixed);
    free(msg);

    /* No scheme, from --url: the source, the requirement, the fix; then
     * where http:// is allowed and for what, and the https:// commands. */
    msg = check_url("prod.ence.do", "--url", 2, &fixed);
    assert_null(fixed);
    assert_non_null(strstr(msg, "error: --url prod.ence.do has no scheme - "
                                "https:// or http:// is required\n"
                                "  give https://prod.ence.do\n"));
    assert_non_null(strstr(msg, "http:// is for a device without its TLS "
                                "certificate (uninitialised, wiped,\n"
                                "  or HTTPS lost) - these commands take it:\n"
                                "    status, checkin, init-device, "
                                "init-wizard, attest show,\n"));
    p = strstr(msg, "the key and crypto commands need https://:\n");
    assert_non_null(p);
    /* the http:// list (before p) and the https:// list (after p) */
    assert_non_null(strstr(msg, "attest token (without KID)"));
    assert_true(strstr(msg, "attest token (without KID)") < p);
    assert_true(strstr(msg, "tls-recover") < p);
    assert_true(strstr(msg, "recovery") < p);
    assert_true(strstr(msg, "config") < p);
    assert_true(strstr(msg, "defrag") < p);
    assert_true(strstr(msg, "wipe-device") < p);
    assert_non_null(strstr(p, "    keys, sign, verify, random, ecdh, mac, "
                              "cipher, hpke, xwing, kdf, otp,\n"));
    assert_non_null(strstr(p, "attest token KID"));
    assert_non_null(strstr(p, "ext list"));
    assert_null(strstr(p, "keys types"));
    assert_null(strstr(msg, "keys types"));
    /* the fixed lines (after the two echoing the URL): 80 columns, ASCII */
    (void)assert_top_fits(strchr(strchr(msg, '\n') + 1, '\n') + 1);
    free(msg);

    /* From EHEM_URL; another scheme; no host. */
    msg = check_url("prod.ence.do", "EHEM_URL", 2, &fixed);
    assert_non_null(strstr(msg, "error: EHEM_URL prod.ence.do has no scheme"));
    assert_non_null(strstr(msg, "  give https://prod.ence.do\n"));
    free(msg);
    msg = check_url("ftp://prod.ence.do", "--url", 2, &fixed);
    assert_non_null(strstr(msg, "error: --url ftp://prod.ence.do - only "
                                "https:// or http:// is allowed\n"
                                "  give https://prod.ence.do\n"));
    assert_non_null(strstr(msg, "these commands take it:"));
    free(msg);
    msg = check_url("https://", "--url", 2, &fixed);
    assert_non_null(strstr(msg, "error: --url https:// names no host\n"
                                "  give https://<host>\n"));
    assert_non_null(strstr(msg, "these commands take it:"));
    assert_null(strstr(msg, HEM_TOOL_DEFAULT_HOSTNAME));   /* no guessed host */
    free(msg);
    msg = check_url("ftp://", "--url", 2, &fixed);
    assert_non_null(strstr(msg, "error: --url ftp:// - only https:// or "
                                "http:// is allowed\n"
                                "  give https://<host>\n"));
    assert_null(strstr(msg, HEM_TOOL_DEFAULT_HOSTNAME));
    free(msg);

    /* A misspelt http(s) scheme: the host after it kept, not the whole
     * string; a host merely starting with "http" is a host. */
    {
        static const char *const misspelt[] = {
            "http:/prod.ence.do", "https:prod.ence.do", "https//prod.ence.do",
            "HTTP:prod.ence.do", "https:://prod.ence.do", "https:///prod.ence.do",
        };
        size_t i;
        char want[128];
        for (i = 0; i < sizeof misspelt / sizeof misspelt[0]; i++) {
            msg = check_url(misspelt[i], "EHEM_URL", 2, &fixed);
            assert_null(fixed);
            snprintf(want, sizeof want, "error: EHEM_URL %s has a misspelt "
                     "scheme - https:// or http:// is required\n"
                     "  give https://prod.ence.do\n", misspelt[i]);
            assert_non_null(strstr(msg, want));
            assert_non_null(strstr(msg, "these commands take it:"));
            free(msg);
        }
    }
    msg = check_url("httpbin.org", "--url", 2, &fixed);
    assert_non_null(strstr(msg, "error: --url httpbin.org has no scheme - "
                                "https:// or http:// is required\n"
                                "  give https://httpbin.org\n"));
    free(msg);
    msg = check_url("://prod.ence.do", "--url", 2, &fixed);
    assert_non_null(strstr(msg, "has no scheme - https:// or http:// is "
                                "required\n  give https://prod.ence.do\n"));
    free(msg);

    /* Blanks around the URL: refused as such (quoted), the URL without
     * them given; a correct one inside them needs no http:// note. */
    msg = check_url(" https://127.0.0.1:1", "--url", 2, &fixed);
    assert_null(fixed);
    assert_string_equal(msg, "error: --url ' https://127.0.0.1:1' has blanks "
                             "around it\n  give https://127.0.0.1:1\n");
    free(msg);
    msg = check_url("HTTP://192.168.7.1\r\n", "EHEM_URL", 2, &fixed);
    assert_string_equal(msg, "error: EHEM_URL 'HTTP://192.168.7.1\\r\\n' has "
                             "blanks around it\n"
                             "  give http://192.168.7.1\n");
    free(msg);
    msg = check_url("  prod.ence.do ", "EHEM_URL", 2, &fixed);
    assert_non_null(strstr(msg, "error: EHEM_URL '  prod.ence.do ' has no "
                                "scheme - https:// or http:// is required\n"
                                "  give https://prod.ence.do\n"));
    assert_non_null(strstr(msg, "these commands take it:"));
    free(msg);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_registry_complete),
        cmocka_unit_test(test_auth_classes),
        cmocka_unit_test(test_manual_recovery_section),
        cmocka_unit_test(test_top_page_shape),
        cmocka_unit_test(test_top_page_folds_families),
        cmocka_unit_test(test_families),
        cmocka_unit_test(test_exit_rows),
        cmocka_unit_test(test_option_check),
        cmocka_unit_test(test_per_command_help),
        cmocka_unit_test(test_crypto_commands),
        cmocka_unit_test(test_ops1_commands),
        cmocka_unit_test(test_ops2_commands),
        cmocka_unit_test(test_otpsys_commands),
        cmocka_unit_test(test_top_page_lists_everything),
        cmocka_unit_test(test_url_resolution),
        cmocka_unit_test(test_https_only_commands),
        cmocka_unit_test(test_url_scheme),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}
