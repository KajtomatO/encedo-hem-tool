/*
 * test_wizard.c — hem-tool `init-wizard` (hem-tool-core wizard.c), scripted
 * dialogues over the fake transport.
 *
 * verifies: REQ-TOOL-028 (accepting every default with a typed mnemonic
 *           posts BYTE-IDENTICAL init bodies to init-device with the
 *           equivalent flags — and so do the generated words and explicit
 *           answers; a passphrase mismatch re-prompts; a wrong backup word
 *           shows the words again and re-asks; cancelling — a wrong
 *           hostname at the summary, or the end of input — exits 6 with
 *           no request but the two reads; a typed mnemonic skips
 *           generation and an invalid one re-prompts; after the one
 *           display the words appear in no later output; the passphrase
 *           appears in no output; the device's verdicts map like
 *           init-device's [firmware 1.3.x: a 409 with an initialised
 *           status → 3]; the post-init disk format check precedes the
 *           reboot question; the reboot question - not asked while the
 *           format still runs, the "reboot (required)" next step instead,
 *           exit 0; rev 7: the firmware check comes first - a 1.2.x device
 *           ends the wizard with exit 15 before the first question; the
 *           three policy questions [default no] reach the body like
 *           init-device --policy, the summary names the policy; an answer over the
 *           firmware 1.3.x limit is asked again; disk0 in sectors;
 *           rev 8: with EHEM_PASSPHRASE unset the REQ-TOOL-067 terminal
 *           hook is never called; rev 9: a status read follows the
 *           firmware check - the two reads are the only requests before
 *           the confirmation - and the disk0-size question offers
 *           init-device's default from it [a quarter of a reported card in
 *           whole GiB, else 8388608], its explanation naming the rule)
 *
 * ATTENDED-ONLY live verification (REQ-TEST-007): the real wizard run is
 * the M12 gate's (STEP-M12-140).
 */
#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <cmocka.h>

#include "ehem/ehem.h"
#include "ehem/auth.h"
#include "init_cmd.h"
#include "tool_auth.h"   /* the REQ-TOOL-067 prompt seam */
#include "wizard.h"
#include "proto_auth.h"
#include "ejwt.h"
#include "transport.h"
#include "fake_transport.h"
#include "fixtures/ejwt_login_vector.h"

#define INIT_CHALLENGE_JSON \
    "{\"exp\":2000000000,\"spk\":\"" EJWT_FX_SPK "\",\"jti\":\"" EJWT_FX_JTI "\"," \
    "\"genuine\":\"GEN\",\"eid\":\"" EJWT_FX_EID "\"}"

static const char CI_CHALLENGE[] = "{\"check\":\"BLOB\"}";
static const char CI_VERIFIED[]  = "{\"checked\":\"CLOUD\"}";
static const char CI_OK[]        = "{\"status\":\"OK\"}";
/* Firmware 1.3.x status: right after the init, the disk format done
 * (uptime 101; initialised - no `inited`); the rebooted device (uptime 3). */
static const char STATUS_DONE[]  =
    "{\"ctx\":0,\"uptime\":101,\"temp\":31,\"fls_state\":0,\"cc_mode\":0,"
    "\"format\":\"done\"}";
/* The version replies of the wizard's first request (REQ-TOOL-031). */
static const char VERSION_131[] =
    "{\"hwv\":\"PPA rev 2.2\",\"fwv\":\"Encedo nGINE FW v1.3.1\"}";
static const char VERSION_122[] =
    "{\"hwv\":\"PPA rev 2.2\",\"fwv\":\"Encedo nGINE FW v1.2.2\"}";
static const char STATUS_OK[]    =
    "{\"ctx\":0,\"uptime\":3,\"temp\":35,\"fls_state\":0,\"cc_mode\":0,"
    "\"https\":false}";
/* The status read for the disk0-size default (REQ-TOOL-028 rev 9): no
 * storage entries (an EPA: the 4 GiB fallback), and a PPA with a 64 GiB
 * card (one entry, the number its last sector). */
static const char STATUS_NOCARD[] =
    "{\"inited\":false,\"ctx\":0,\"uptime\":40,\"temp\":31,"
    "\"fls_state\":0,\"cc_mode\":0}";
static const char STATUS_CARD64[] =
    "{\"inited\":false,\"ctx\":0,\"uptime\":40,\"temp\":31,"
    "\"fls_state\":0,\"cc_mode\":0,\"storage\":[\"134217727:-\"]}";

/* A valid 24-word vector (test_bip39.c, the Manager-code fixtures): its words
 * are distinct from every other word the wizard prints, "bless" is unique. */
static const char LETTER[] =
    "letter advice cage absurd amount doctor acoustic avoid letter advice "
    "cage absurd amount doctor acoustic avoid letter advice cage absurd "
    "amount doctor acoustic bless";
static const char *const LETTER_WORDS[] = {
    "letter", "advice", "cage", "absurd", "amount", "doctor", "acoustic",
    "avoid", "bless",
};
static const unsigned POSITIONS[3] = { 2, 13, 24 };   /* advice, amount, bless */

#define PASS EJWT_FX_PASSPHRASE
/* The 16 settings prompts: user, email, then Enter for the 11 fields that
 * have a default — hostname's is my.ence.do (REQ-TOOL-028 rev 3) — and the
 * three policy questions (rev 7, default no). */
#define POLICY_DEFAULTS   "\n\n\n"
#define SETTINGS_DEFAULTS "alice\nalice@example.com\n\n\n\n\n\n\n\n\n\n\n\n" \
                          POLICY_DEFAULTS
#define PASSPHRASE_TWICE  PASS "\n" PASS "\n"
#define TYPED_LETTER      "t\n" "letter advice cage absurd amount doctor acoustic " \
                          "avoid letter advice cage absurd amount doctor acoustic " \
                          "avoid letter advice cage absurd amount doctor acoustic bless\n"
#define CONFIRM           "my.ence.do\n"

#define FAST_KDF_ITERS 1000

static int64_t g_now;
static int64_t test_now_fn(void) { return g_now; }

static int setup_clock(void **state)
{
    (void)state;
    g_now = EJWT_FX_NOW;
    ehem_auth_test_set_clock(test_now_fn);
    ehem_auth_test_set_kdf_iters(FAST_KDF_ITERS);
    return 0;
}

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

static size_t count(const char *hay, const char *needle)
{
    size_t n = 0;
    const char *p = hay;
    while ((p = strstr(p, needle)) != NULL) {
        n++;
        p += strlen(needle);
    }
    return n;
}

static void push(ehem_transport *fake, int status, const char *body)
{
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, status, body), 0);
}

static void make_reply(char *out, size_t cap, int reboot_required)
{
    char payload[96], seg[160];
    int m = snprintf(payload, sizeof payload, "{\"exp\":%lld,\"k\":\"init\"}",
                     (long long)(EJWT_FX_NOW + 100000));
    size_t n = ehem_b64url_encode((const uint8_t *)payload, (size_t)m, seg, sizeof seg);
    assert_int_not_equal(n, (size_t)-1);
    snprintf(out, cap, "{\"instanceid\":\"uuid-wiz-1\",\"token\":\"hdr.%s.sig\","
                       "\"reboot_required\":%s}",
             seg, reboot_required ? "true" : "false");
}

/* A fake whose first replies are the wizard's firmware check (version
 * 1.3.1, request 0) and its status read for the disk0-size default (`status`,
 * request 1). */
static ehem_transport *fake_wiz_status(const char *status)
{
    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push(fake, 200, VERSION_131);
    push(fake, 200, status);
    return fake;
}
#define fake_wiz() fake_wiz_status(STATUS_NOCARD)

/* The wizard: version (0), status (1), check-in (2..4), GET init (5), POST
 * init (6), the post-init format check (7: status, format "done").
 * init-device (no firmware check of its own - main.c's; the status read
 * only without a disk0 size, `with_status`): one or two indices lower. */
static ehem_transport *fake_init_ok_v(int reboot_required, int with_version,
                                      int with_status)
{
    char reply[512];
    ehem_transport *fake = with_version ? fake_wiz() : fake_transport_new();
    assert_non_null(fake);
    if (!with_version && with_status) {
        push(fake, 200, STATUS_NOCARD);
    }
    make_reply(reply, sizeof reply, reboot_required);
    push(fake, 200, CI_CHALLENGE);
    push(fake, 200, CI_VERIFIED);
    push(fake, 200, CI_OK);
    push(fake, 200, INIT_CHALLENGE_JSON);
    push(fake, 200, reply);
    push(fake, 200, STATUS_DONE);
    return fake;
}
#define fake_init_ok(r) fake_init_ok_v((r), 1, 1)

/* The requests of a wizard that ended at the firmware check. */
static void assert_only_version(ehem_transport *fake)
{
    assert_int_equal((int)fake_transport_request_count(fake), 1);
    assert_string_equal(fake_transport_request(fake, 0)->path,
                        "/api/system/version");
}

/* The requests a cancelled wizard made: the firmware check and the status
 * read for the disk0-size default, both reads (REQ-TOOL-028 rev 9). */
static void assert_only_reads(ehem_transport *fake)
{
    assert_int_equal((int)fake_transport_request_count(fake), 2);
    assert_string_equal(fake_transport_request(fake, 0)->path,
                        "/api/system/version");
    assert_string_equal(fake_transport_request(fake, 1)->path,
                        "/api/system/status");
}

static ehem_ctx *ctx_with(ehem_transport *fake)
{
    ehem_options opts;
    ehem_ctx *ctx = NULL;
    ehem_options_init(&opts);
    opts.transport = fake;
    assert_int_equal(ehem_ctx_create("http://hem.local", &opts, &ctx), EHEM_OK);
    return ctx;
}

/* The POST init body (request `idx`) as a NUL-terminated copy. */
static char *posted_body_at(ehem_transport *fake, size_t idx)
{
    const fake_captured_request *post = fake_transport_request(fake, idx);
    char *copy;
    assert_non_null(post);
    assert_int_equal(post->method, EHEM_HTTP_POST);
    assert_string_equal(post->path, "/api/auth/init");
    copy = malloc(post->body_len + 1);
    assert_non_null(copy);
    memcpy(copy, post->body, post->body_len);
    copy[post->body_len] = '\0';
    return copy;
}
#define posted_body(f) posted_body_at((f), 6)     /* the wizard's */

/* init-device's body for the equivalent flags (`tweak` sets the non-default
 * ones). */
static char *init_device_body(const char *words, void (*tweak)(hem_init_opts *))
{
    ehem_transport *fake;
    ehem_ctx *ctx;
    FILE *out = tmpfile();
    hem_init_opts o;
    char *body;

    assert_non_null(out);
    memset(&o, 0, sizeof o);
    o.passphrase = PASS;
    o.master_words = words;
    o.user = "alice";
    o.email = "alice@example.com";
    o.hostname = "my.ence.do";
    o.out = out;
    o.err = out;
    if (tweak != NULL) {
        tweak(&o);
    }
    fake = fake_init_ok_v(0, 0, o.disk0_size == 0);
    ctx = ctx_with(fake);
    assert_int_equal(hem_init_device_run(ctx, &o), HEM_INIT_OK);
    body = posted_body_at(fake, o.disk0_size == 0 ? 5 : 4);
    fclose(out);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
    return body;
}

typedef struct {
    int   rc;
    char *out;
    char *err;
} run_result;

/* Run the wizard on `script` against `fake`. */
static run_result run_wizard(ehem_transport *fake, const char *script,
                             const char *test_words)
{
    ehem_ctx *ctx = ctx_with(fake);
    FILE *in = tmpfile(), *out = tmpfile(), *err = tmpfile();
    hem_wizard_opts o;
    run_result r;

    assert_non_null(in);
    assert_non_null(out);
    assert_non_null(err);
    fputs(script, in);
    rewind(in);
    memset(&o, 0, sizeof o);
    o.url = "http://hem.local";
    o.in = in;
    o.out = out;
    o.err = err;
    o.poll_attempts = 4;
    o.poll_delay_ms = 0;
    o.test_words = test_words;
    o.test_positions = POSITIONS;
    r.rc = hem_init_wizard_run(ctx, &o);
    r.out = slurp(out);
    r.err = slurp(err);
    fclose(in);
    fclose(out);
    fclose(err);
    ehem_ctx_destroy(ctx);
    return r;
}

static void assert_no_secrets(const run_result *r)
{
    assert_null(strstr(r->out, PASS));
    assert_null(strstr(r->err, PASS));
}

static void run_free(run_result *r)
{
    free(r->out);
    free(r->err);
}

/* Every default + a typed mnemonic: init-device's exact body; the typed
 * words and the passphrase are never printed. */
static void test_defaults_match_init_device(void **state)
{
    (void)state;
    char *want = init_device_body(LETTER, NULL);
    ehem_transport *fake = fake_init_ok(0);
    FILE *tin = tmpfile(), *tout = tmpfile();
    run_result r;
    char *got;
    size_t i;

    /* verifies: REQ-TOOL-028 rev 8 - with no passphrase at hand (the core
     * reads no env; main.c passes none to the wizard) and the REQ-TOOL-067
     * prompt enabled, the wizard's own passphrase questions are the only
     * ones: the terminal hook is never called. */
    assert_non_null(tin);
    assert_non_null(tout);
    hem_tool_set_prompt_terminal(tin, tout);
    r = run_wizard(fake, SETTINGS_DEFAULTS PASSPHRASE_TWICE TYPED_LETTER
                   CONFIRM, NULL);
    assert_int_equal((int)hem_tool_prompt_count(), 0);
    hem_tool_set_prompt_terminal(NULL, NULL);
    fclose(tin);
    fclose(tout);

    assert_int_equal(r.rc, HEM_INIT_OK);
    assert_int_equal((int)fake_transport_request_count(fake), 8);
    assert_string_equal(fake_transport_request(fake, 0)->path,
                        "/api/system/version");
    assert_string_equal(fake_transport_request(fake, 1)->path,
                        "/api/system/status");
    got = posted_body(fake);
    assert_string_equal(got, want);                       /* byte-identical */
    assert_non_null(strstr(r.out, "  policy           none\n"));
    /* verifies: REQ-TOOL-028 rev 9 - a status without a card size: the
     * question offers init-device's fallback (hem-tool's) and says why. */
    assert_non_null(strstr(r.out, "  disk0-size [8388608]: "));
    assert_non_null(strstr(r.out, "The default is hem-tool's\n  fallback, "
                                  "4 GiB: the status gives no card size of "
                                  "2 GiB or more"));
    assert_non_null(strstr(r.out, "  disk0-size       8388608 sectors\n"));
    assert_non_null(strstr(r.out, "  raw_ecdh_enabled [y/N]: "));
    assert_non_null(strstr(r.out, "tls-recover"));
    /* REQ-TOOL-028 rev 3: hostname offers my.ence.do and Enter took it (the
     * body above carries init-device's "my.ence.do"); user and email have no
     * default. */
    assert_non_null(strstr(r.out, "  hostname [my.ence.do]: "));
    assert_non_null(strstr(r.out, "  user: "));
    assert_null(strstr(r.out, "  user ["));
    assert_non_null(strstr(r.out, "  email: "));
    assert_null(strstr(r.out, "  email ["));
    assert_non_null(strstr(r.out, "Summary - nothing has been sent"));
    assert_non_null(strstr(r.out, "typed in (not shown)"));
    assert_non_null(strstr(r.out, "initialised: instanceid=uuid-wiz-1"));
    assert_null(strstr(r.out, "MASTER MNEMONIC"));        /* no generation */
    for (i = 0; i < sizeof LETTER_WORDS / sizeof LETTER_WORDS[0]; i++) {
        assert_null(strstr(r.out, LETTER_WORDS[i]));      /* typed words unseen */
    }
    assert_no_secrets(&r);
    assert_int_equal(count(r.err, "not a terminal"), 1);
    free(got);
    free(want);
    run_free(&r);
    fake_transport_free(fake);
}

/* Generated words: shown once, a wrong backup word shows them again and
 * re-asks (case does not matter), then the same body as init-device with
 * those words; after the last display no word appears again. */
static void test_generated_words_backup(void **state)
{
    (void)state;
    char *want = init_device_body(LETTER, NULL);
    ehem_transport *fake = fake_init_ok(0);
    run_result r = run_wizard(fake, SETTINGS_DEFAULTS PASSPHRASE_TWICE
                              "\n"                          /* generate */
                              "advice\nwrong\nbless\n"      /* word 13 wrong */
                              "Advice\namount\nBLESS\n"     /* right */
                              CONFIRM, LETTER);
    const char *tail;
    char *got;
    size_t i;

    assert_int_equal(r.rc, HEM_INIT_OK);
    got = posted_body(fake);
    assert_string_equal(got, want);
    assert_int_equal(count(r.out, "MASTER MNEMONIC - WRITE DOWN"), 2);
    assert_int_equal(count(r.out, "does not match"), 1);
    assert_int_equal(count(r.out, "backup confirmed"), 1);
    assert_non_null(strstr(r.out, "positions 2, 13 and 24"));
    assert_int_equal(count(r.out, "bless"), 2);           /* the two displays only */
    tail = strstr(r.out, "backup confirmed");
    assert_non_null(tail);
    for (i = 0; i < sizeof LETTER_WORDS / sizeof LETTER_WORDS[0]; i++) {
        assert_null(strstr(tail, LETTER_WORDS[i]));
    }
    assert_non_null(strstr(r.out, "generated and backed up"));
    assert_no_secrets(&r);
    free(got);
    free(want);
    run_free(&r);
    fake_transport_free(fake);
}

/* A passphrase mismatch (and an empty one) re-prompts; cancelling at the
 * summary then exits 6 with only the two reads. */
static void test_passphrase_mismatch_then_cancel(void **state)
{
    (void)state;
    ehem_transport *fake = fake_wiz();
    run_result r;

    assert_non_null(fake);
    r = run_wizard(fake, SETTINGS_DEFAULTS
                   "\n"                                      /* empty */
                   PASS "\nsomething-else\n"                 /* mismatch */
                   PASSPHRASE_TWICE TYPED_LETTER
                   "not.the.host\n", NULL);
    assert_int_equal(r.rc, HEM_WIZARD_CANCELLED);
    assert_int_equal(HEM_WIZARD_CANCELLED, 6);
    assert_only_reads(fake);
    assert_int_equal(count(r.out, "cannot be empty"), 1);
    assert_int_equal(count(r.out, "differ"), 1);
    assert_non_null(strstr(r.out, "Summary"));
    assert_non_null(strstr(r.out, "cancelled - nothing was sent"));
    assert_null(strstr(r.out, "something-else"));
    assert_no_secrets(&r);
    run_free(&r);
    fake_transport_free(fake);
}

/* REQ-TOOL-028 rev 3: user and email have no default — an empty answer
 * re-asks; hostname offers my.ence.do and Enter takes it (the summary shows
 * it). Cancelled at the typed confirmation: exit 6, only the two reads. */
static void test_required_fields_reprompt(void **state)
{
    (void)state;
    ehem_transport *fake = fake_wiz();
    run_result r;

    assert_non_null(fake);
    r = run_wizard(fake, "\n" "alice\n"                   /* user: empty, then */
                   "\n" "alice@example.com\n"              /* email: empty, then */
                   "\n\n\n\n\n\n\n\n\n\n\n"                /* hostname .. ctx */
                   POLICY_DEFAULTS
                   PASSPHRASE_TWICE TYPED_LETTER "x\n", NULL);
    assert_int_equal(r.rc, HEM_WIZARD_CANCELLED);
    assert_only_reads(fake);
    assert_int_equal(count(r.out, "user is required"), 1);
    assert_int_equal(count(r.out, "email is required"), 1);
    assert_null(strstr(r.out, "hostname is required"));
    assert_int_equal(count(r.out, "  hostname [my.ence.do]: "), 1);
    assert_non_null(strstr(r.out, "hostname         my.ence.do"));
    assert_non_null(strstr(r.out, "('my.ence.do')"));      /* the confirmation */
    assert_no_secrets(&r);
    run_free(&r);
    fake_transport_free(fake);
}

/* The end of input at any prompt cancels: exit 6, only the two reads. */
static void test_end_of_input_cancels(void **state)
{
    (void)state;
    const char *scripts[] = {
        "",
        "alice\n",
        SETTINGS_DEFAULTS PASS "\n",
        SETTINGS_DEFAULTS PASSPHRASE_TWICE "t\n",
        SETTINGS_DEFAULTS PASSPHRASE_TWICE "\nadvice\n",
        SETTINGS_DEFAULTS PASSPHRASE_TWICE TYPED_LETTER,
    };
    size_t k;
    for (k = 0; k < sizeof scripts / sizeof scripts[0]; k++) {
        ehem_transport *fake = fake_wiz();
        run_result r;
        assert_non_null(fake);
        r = run_wizard(fake, scripts[k], LETTER);
        assert_int_equal(r.rc, HEM_WIZARD_CANCELLED);
        assert_only_reads(fake);
        run_free(&r);
        fake_transport_free(fake);
    }
}

/* An invalid typed mnemonic re-prompts without quoting it back. */
static void test_invalid_mnemonic_reprompts(void **state)
{
    (void)state;
    ehem_transport *fake = fake_wiz();
    run_result r;

    assert_non_null(fake);
    r = run_wizard(fake, SETTINGS_DEFAULTS PASSPHRASE_TWICE
                   "t\nabandon abandon zebra\n"
                   "letter advice cage absurd amount doctor acoustic avoid letter "
                   "advice cage absurd amount doctor acoustic avoid letter advice "
                   "cage absurd amount doctor acoustic bless\n"
                   "nope\n", NULL);
    assert_int_equal(r.rc, HEM_WIZARD_CANCELLED);
    assert_int_equal(count(r.out, "not a valid 24-word mnemonic"), 1);
    assert_null(strstr(r.out, "zebra"));
    assert_null(strstr(r.err, "zebra"));
    assert_null(strstr(r.out, "abandon"));
    assert_only_reads(fake);
    run_free(&r);
    fake_transport_free(fake);
}

static void tweak_explicit(hem_init_opts *o)
{
    o->ip = "10.0.0.9/16";
    o->storage_mode = 83;
    o->disk0_size = 4194304;
    o->origin = "https://app";
    o->dnsd = 1;
    o->no_trusted_backend = 1;
    o->gen_csr = 1;
    o->ctx_id = 5;
    o->hostname = "dev.ence.do";          /* typed over the my.ence.do default */
    o->policy_list = "raw_ecdh_enabled,pubkey_in_list";
}

/* Explicit answers (after rejected ones) reach the body exactly as the
 * equivalent init-device flags. */
static void test_explicit_answers_match_flags(void **state)
{
    (void)state;
    char *want = init_device_body(LETTER, tweak_explicit);
    ehem_transport *fake = fake_init_ok(0);
    run_result r = run_wizard(fake,
                              "alice\nalice@example.com\ndev.ence.do\n"
                              "10.0.0.9/16\n"
                              "99\n83\n"                     /* storage: 99 refused */
                              "abc\n4194304\n"               /* disk0 */
                              "https://app\n"
                              "maybe\ny\n"                   /* dnsd */
                              "\n"                           /* trusted-ts: yes */
                              "n\n"                          /* trusted-backend */
                              "\n"                           /* allow-keysearch: yes */
                              "yes\n"                        /* gen-csr */
                              "-1\n5\n"                      /* ctx: -1 refused */
                              "y\n\nyes\n"                  /* policy */
                              PASSPHRASE_TWICE TYPED_LETTER "dev.ence.do\n", NULL);
    char *got;

    assert_int_equal(r.rc, HEM_INIT_OK);
    got = posted_body(fake);
    assert_string_equal(got, want);
    assert_non_null(strstr(r.out, "one of: 81 83 161 163 80 160"));
    assert_non_null(strstr(r.out, "  policy           raw_ecdh_enabled,"
                                  "pubkey_in_list\n"));
    assert_non_null(strstr(r.err, "warning: raw_ecdh_enabled is set"));
    assert_non_null(strstr(r.out, "answer y or n"));
    assert_int_equal(count(r.out, "a whole number from"), 2);
    free(got);
    free(want);
    run_free(&r);
    fake_transport_free(fake);
}

/* The device's verdicts map like init-device's (firmware 1.3.x: 409 + an
 * initialised status → 3; 406 → 1, never 3); the reboot question: yes
 * reboots and waits, no leaves the next-steps hint. */
static void test_verdicts_and_reboot_question(void **state)
{
    (void)state;
    ehem_transport *fake;
    run_result r;

    /* 409 on GET init + an initialised status (the SDK's probe, then the
     * tool's) → already initialised, exit 3. */
    fake = fake_wiz();
    push(fake, 200, CI_CHALLENGE);
    push(fake, 200, CI_VERIFIED);
    push(fake, 200, CI_OK);
    push(fake, 409, NULL);
    push(fake, 200, STATUS_DONE);
    push(fake, 200, STATUS_DONE);
    r = run_wizard(fake, SETTINGS_DEFAULTS PASSPHRASE_TWICE TYPED_LETTER CONFIRM, NULL);
    assert_int_equal(r.rc, HEM_INIT_ALREADY);
    run_free(&r);
    fake_transport_free(fake);

    /* 406 on POST init: the configuration write failed → 1, not 3. */
    fake = fake_wiz();
    push(fake, 200, CI_CHALLENGE);
    push(fake, 200, CI_VERIFIED);
    push(fake, 200, CI_OK);
    push(fake, 200, INIT_CHALLENGE_JSON);
    push(fake, 406, NULL);
    r = run_wizard(fake, SETTINGS_DEFAULTS PASSPHRASE_TWICE TYPED_LETTER CONFIRM, NULL);
    assert_int_equal(r.rc, HEM_INIT_RUNTIME);
    run_free(&r);
    fake_transport_free(fake);

    /* reboot_required + "y" → reboot, seen down, back. */
    fake = fake_init_ok(1);
    push(fake, 200, NULL);                                   /* 8: reboot */
    assert_int_equal(fake_transport_push_response(fake, EHEM_ERR_UNREACHABLE, 0, NULL), 0);
    push(fake, 200, STATUS_OK);                              /* 10: back */
    r = run_wizard(fake, SETTINGS_DEFAULTS PASSPHRASE_TWICE TYPED_LETTER CONFIRM "y\n",
                   NULL);
    assert_int_equal(r.rc, HEM_INIT_OK);
    assert_int_equal((int)fake_transport_request_count(fake), 11);
    assert_string_equal(fake_transport_request(fake, 7)->path, "/api/system/status");
    assert_string_equal(fake_transport_request(fake, 8)->path, "/api/system/reboot");
    assert_non_null(strstr(r.out, "reboot now and wait"));
    assert_non_null(strstr(r.out, "device back"));
    run_free(&r);
    fake_transport_free(fake);

    /* reboot_required, but the disk format outlasts the wait (4 polls,
     * status3): the warning, NO reboot question (its "yes" could not be
     * honoured), no reboot request, the "reboot (required)" next step,
     * exit 0 - the init itself succeeded (as init-device without
     * --reboot). The "y" in the script stays unread. */
    fake = fake_wiz();
    {
        char reply[512];
        static const char STATUS_FORMATTING[] =
            "{\"ctx\":0,\"uptime\":101,\"temp\":31,\"fls_state\":0,"
            "\"cc_mode\":0,\"format\":\"status3\"}";
        size_t i;
        make_reply(reply, sizeof reply, 1);
        push(fake, 200, CI_CHALLENGE);
        push(fake, 200, CI_VERIFIED);
        push(fake, 200, CI_OK);
        push(fake, 200, INIT_CHALLENGE_JSON);
        push(fake, 200, reply);
        for (i = 0; i < 4; i++) {
            push(fake, 200, STATUS_FORMATTING);
        }
    }
    r = run_wizard(fake, SETTINGS_DEFAULTS PASSPHRASE_TWICE TYPED_LETTER CONFIRM "y\n",
                   NULL);
    assert_int_equal(r.rc, HEM_INIT_OK);
    assert_int_equal((int)fake_transport_request_count(fake), 11);
    {
        size_t i;
        for (i = 0; i < fake_transport_request_count(fake); i++) {
            assert_string_not_equal(fake_transport_request(fake, i)->path,
                                    "/api/system/reboot");
        }
    }
    assert_non_null(strstr(r.err, "the disk format has not finished yet"));
    assert_null(strstr(r.out, "reboot now and wait"));
    assert_null(strstr(r.err, "not rebooting while the disk format runs"));
    assert_non_null(strstr(r.out, "hem-tool reboot (required)"));
    run_free(&r);
    fake_transport_free(fake);

    /* reboot_required + "n" → no reboot request, the hint instead. */
    fake = fake_init_ok(1);
    r = run_wizard(fake, SETTINGS_DEFAULTS PASSPHRASE_TWICE TYPED_LETTER CONFIRM "n\n",
                   NULL);
    assert_int_equal(r.rc, HEM_INIT_OK);
    assert_int_equal((int)fake_transport_request_count(fake), 8);
    assert_non_null(strstr(r.out, "hem-tool reboot (required)"));
    run_free(&r);
    fake_transport_free(fake);
}

/* REQ-TOOL-028 rev 7: a firmware 1.2.x device ends the wizard before the
 * first question - exit 15, one request, no prompt printed. */
static void test_firmware_check_first(void **state)
{
    (void)state;
    ehem_transport *fake = fake_transport_new();
    run_result r;

    assert_non_null(fake);
    push(fake, 200, VERSION_122);
    r = run_wizard(fake, SETTINGS_DEFAULTS, NULL);
    assert_int_equal(r.rc, 15);
    assert_only_version(fake);
    assert_null(strstr(r.out, "  user: "));
    assert_non_null(strstr(r.err, "1.2.2"));
    run_free(&r);
    fake_transport_free(fake);
}

/* An answer over the firmware 1.3.x limit is asked again (user 64 bytes,
 * hostname 56 bytes); cancelled at the confirmation. */
static void test_limits_reasked(void **state)
{
    (void)state;
    ehem_transport *fake = fake_wiz();
    run_result r;

    r = run_wizard(fake,
                   "uuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuu\n"
                   "alice\nalice@example.com\n"
                   "hhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhh\n"
                   "\n\n\n\n\n\n\n\n\n\n\n" POLICY_DEFAULTS
                   PASSPHRASE_TWICE TYPED_LETTER "x\n", NULL);
    assert_int_equal(r.rc, HEM_WIZARD_CANCELLED);
    assert_only_reads(fake);
    assert_non_null(strstr(r.out, "too long (at most 63 bytes)"));
    assert_non_null(strstr(r.out, "too long (at most 55 bytes)"));
    assert_non_null(strstr(r.out, "hostname         my.ence.do"));
    run_free(&r);
    fake_transport_free(fake);
}

/* verifies: REQ-TOOL-028 rev 9 - the disk0-size question offers
 * init-device's default from the status read (a 64 GiB card -> a quarter,
 * 16 GiB = 33554432 sectors), its explanation names the rule, Enter takes
 * it into the summary; cancelled at the confirmation: only the two reads. */
static void test_disk0_default_from_card(void **state)
{
    (void)state;
    ehem_transport *fake = fake_wiz_status(STATUS_CARD64);
    run_result r;

    r = run_wizard(fake, SETTINGS_DEFAULTS PASSPHRASE_TWICE TYPED_LETTER "x\n",
                   NULL);
    assert_int_equal(r.rc, HEM_WIZARD_CANCELLED);
    assert_only_reads(fake);
    assert_non_null(strstr(r.out, "  disk0-size [33554432]: "));
    assert_non_null(strstr(r.out, "The default is Encedo\n  Manager's: a "
                                  "quarter of the card in whole GiB (the "
                                  "status reports 64 GiB)"));
    assert_non_null(strstr(r.out, "  disk0-size       33554432 sectors\n"));
    run_free(&r);
    fake_transport_free(fake);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test_setup(test_defaults_match_init_device, setup_clock),
        cmocka_unit_test_setup(test_disk0_default_from_card, setup_clock),
        cmocka_unit_test_setup(test_firmware_check_first, setup_clock),
        cmocka_unit_test_setup(test_limits_reasked, setup_clock),
        cmocka_unit_test_setup(test_generated_words_backup, setup_clock),
        cmocka_unit_test_setup(test_passphrase_mismatch_then_cancel, setup_clock),
        cmocka_unit_test_setup(test_required_fields_reprompt, setup_clock),
        cmocka_unit_test_setup(test_end_of_input_cancels, setup_clock),
        cmocka_unit_test_setup(test_invalid_mnemonic_reprompts, setup_clock),
        cmocka_unit_test_setup(test_explicit_answers_match_flags, setup_clock),
        cmocka_unit_test_setup(test_verdicts_and_reboot_question, setup_clock),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}
