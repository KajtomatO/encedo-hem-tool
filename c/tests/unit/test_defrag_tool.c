/*
 * test_defrag_tool.c — hem-tool `defrag check` / `defrag start`
 * (hem-tool-core defrag_cmd.c) driven offline through the fake transport,
 * with the firmware 1.3.x replies of the SDK's tests/unit/test_defrag.c
 * (OAS_REPORT, NOTHING_REPORT, INVALID_REPORT), test_config.c (the config
 * reply's hostname) and test_system.c (the status replies).
 *
 * verifies: REQ-TOOL-051 (the OAS report prints `used: 114848 bytes, 243
 *           keys`, `deleted: 46 records, 12352 bytes`, `reclaimable: yes,
 *           12352 bytes`, exit 0, one acquisition for system:config and one
 *           GET; nothing reclaimable -> "nothing worth reclaiming", 0;
 *           invalid 2 -> the "fail their check" verdict, 3; broken 1 -> the
 *           broken-ranges line, 3; absent members print "-", 0; 409 -> 16,
 *           503 -> 16 with the free-RAM detail, 403 -> 1, a 200 without
 *           `reclaimable` -> 1; --mobile one push for system:config),
 *           REQ-TOOL-052 (requests in order version, status, login, check,
 *           start; `y` -> 0 "restarts"; `n` / end of input / `yes` / `Y` -> 3 with
 *           no start; --yes skips the y/N when broken is 0; with broken 1
 *           the typed hostname is asked even under --yes - wrong -> 3, right
 *           -> start; nothing reclaimable -> 0 no start; invalid -> 16 no
 *           start; start 200 -> 0 "nothing to reclaim"; start 409 with the
 *           report -> 16 naming 2 records; 503 -> 16; --wait: a lower uptime
 *           then no defrag member -> 0, `defrag: service` -> 5, no answer ->
 *           4; --mobile ONE push for check, config and start),
 *           REQ-TOOL-033 (one acquisition per command)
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
#include "ehem/system.h"
#include "defrag_cmd.h"
#include "restart_wait.h"
#include "proto_auth.h"
#include "ejwt.h"
#include "transport.h"
#include "fake_transport.h"
#include "tool_auth.h"
#include "fixtures/ejwt_login_vector.h"
#include "scope_claim.h"

#define CHALLENGE_JSON \
    "{\"eid\":\"" EJWT_FX_EID "\",\"spk\":\"" EJWT_FX_SPK "\"," \
    "\"jti\":\"" EJWT_FX_JTI "\",\"exp\":2000000000,\"lbl\":\"alice\"}"
#define B64_32 "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
#define VERSION_131 "{\"hwv\":\"PPA rev 2.2\",\"fwv\":\"Encedo nGINE FW v1.3.1\"," \
                    "\"blv\":\"Encedo nGINE BL v1.1.0\"}"
#define CHECK_PATH  "/api/system/defrag/check"
#define START_PATH  "/api/system/defrag/start"
#define STATUS_PATH "/api/system/status"
#define CONFIG_PATH "/api/system/config"

/* SDK tests/unit/test_defrag.c. */
static const char OAS_REPORT[] =
    "{\"used\":114848,\"keys\":243,\"deleted\":46,\"deleted_size\":12352,"
    "\"invalid\":0,\"duplicates\":0,\"reclaimable\":true,"
    "\"reclaimable_size\":12352,\"broken\":0,\"broken_size\":0,"
    "\"reserved\":\"idle\"}";
static const char NOTHING_REPORT[] =
    "{\"used\":2048,\"keys\":2,\"deleted\":3,\"deleted_size\":480,"
    "\"invalid\":0,\"duplicates\":0,\"reclaimable\":false,"
    "\"reclaimable_size\":0,\"broken\":0,\"broken_size\":0,"
    "\"reserved\":\"idle\"}";
static const char INVALID_REPORT[] =
    "{\"used\":4096,\"keys\":7,\"deleted\":1,\"deleted_size\":160,"
    "\"invalid\":2,\"duplicates\":0,\"reclaimable\":false,"
    "\"reclaimable_size\":0,\"broken\":0,\"broken_size\":0,"
    "\"reserved\":\"idle\"}";
/* A reclaimable report with one broken key-chain range (firmware 1.3.1). */
static const char BROKEN_REPORT[] =
    "{\"used\":114848,\"keys\":243,\"deleted\":46,\"deleted_size\":12352,"
    "\"invalid\":0,\"duplicates\":0,\"reclaimable\":true,"
    "\"reclaimable_size\":12352,\"broken\":1,\"broken_size\":4096,"
    "\"reserved\":\"ours\"}";
/* SDK tests/unit/test_defrag.c test_check_optional_members (MINIMAL, the
 * extra members dropped). */
static const char MINIMAL_REPORT[] =
    "{\"keys\":5,\"deleted\":0,\"invalid\":0,\"reclaimable\":false}";

#define STATUS_UP(uptime) \
    "{\"ctx\":0,\"uptime\":" #uptime ",\"temp\":31,\"fls_state\":0," \
    "\"cc_mode\":0}"
#define CONFIG_HOST \
    "{\"hostname\":\"my.ence.do\",\"user\":\"John Doe\"," \
    "\"instanceid\":\"378a463a-70a8-4d52-b199-b20cc4b8833c\"}"

/* --- plumbing ------------------------------------------------------------ */

static int64_t g_now;
static int64_t test_now_fn(void) { return g_now; }

static char *slurp(FILE *f)
{
    long len;
    char *b;
    fflush(f);
    fseek(f, 0, SEEK_END);
    len = ftell(f);
    rewind(f);
    b = malloc((size_t)len + 1);
    assert_non_null(b);
    assert_int_equal(fread(b, 1, (size_t)len, f), (size_t)len);
    b[len] = '\0';
    return b;
}

static FILE *file_with(const char *text)
{
    FILE *f = tmpfile();
    size_t n = strlen(text);
    assert_non_null(f);
    if (n > 0) {
        assert_int_equal(fwrite(text, 1, n, f), n);
    }
    rewind(f);
    return f;
}

typedef struct {
    ehem_transport *fake;
    ehem_ctx       *ctx;
    ehem_transport *probe_fake;   /* --wait: the probe's own device */
    ehem_ctx       *probe_ctx;
    FILE           *in, *out, *err;
    char           *out_text, *err_text;
} env_t;

static ehem_ctx *new_ctx(ehem_transport *fake, int mobile)
{
    ehem_options opts;
    ehem_ctx *ctx = NULL;
    ehem_options_init(&opts);
    opts.transport = fake;
    if (mobile) {
        opts.confirm_timeout_ms = 2000;
    }
    assert_int_equal(ehem_ctx_create("https://hem.local", &opts, &ctx),
                     EHEM_OK);
    return ctx;
}

static void env_open_mobile(env_t *e, int mobile, const char *stdin_text)
{
    memset(e, 0, sizeof *e);
    g_now = EJWT_FX_NOW;
    ehem_auth_test_set_clock(test_now_fn);
    ehem_auth_test_set_kdf_iters(1000);
    e->fake = fake_transport_new();
    assert_non_null(e->fake);
    e->ctx = new_ctx(e->fake, mobile);
    e->probe_fake = fake_transport_new();
    assert_non_null(e->probe_fake);
    e->probe_ctx = new_ctx(e->probe_fake, 0);
    e->in = file_with(stdin_text);
    e->out = tmpfile();
    e->err = tmpfile();
    assert_non_null(e->out);
    assert_non_null(e->err);
}

static void env_open(env_t *e, const char *stdin_text)
{
    env_open_mobile(e, 0, stdin_text);
}

static void env_capture(env_t *e)
{
    e->out_text = slurp(e->out);
    e->err_text = slurp(e->err);
}

static void env_close(env_t *e)
{
    free(e->out_text);
    free(e->err_text);
    fclose(e->in);
    fclose(e->out);
    fclose(e->err);
    ehem_ctx_destroy(e->ctx);
    fake_transport_free(e->fake);
    ehem_ctx_destroy(e->probe_ctx);
    fake_transport_free(e->probe_fake);
}

static void push_to(ehem_transport *f, long status, const char *body)
{
    assert_int_equal(fake_transport_push_response(f, EHEM_OK, status, body),
                     0);
}

static void push(env_t *e, long status, const char *body)
{
    push_to(e->fake, status, body);
}

static void push_login(env_t *e)
{
    char payload[96], seg[160], resp[768];
    int m;
    size_t sn;
    push(e, 200, CHALLENGE_JSON);
    m = snprintf(payload, sizeof payload, "{\"exp\":%lld,\"k\":\"st\"}",
                 (long long)(EJWT_FX_NOW + 100000));
    sn = ehem_b64url_encode((const uint8_t *)payload, (size_t)m, seg,
                            sizeof seg);
    assert_int_not_equal(sn, (size_t)-1);
    snprintf(resp, sizeof resp, "{\"token\":\"hdr.%s.sig\"}", seg);
    push(e, 200, resp);
}

static void push_mobile_acquisition(env_t *e)
{
    char payload[64], seg[128], reply[512];
    int m = snprintf(payload, sizeof payload, "{\"exp\":%lld}",
                     (long long)9000000000LL);
    size_t sn = ehem_b64url_encode((const uint8_t *)payload, (size_t)m,
                                   seg, sizeof seg);
    assert_int_not_equal(sn, (size_t)-1);
    push(e, 200, "{\"epk\":\"" B64_32 "\"}");
    push(e, 200, "{\"authreq\":\"a.b.c\",\"epk\":\"" B64_32 "\"}");
    push(e, 200, "{\"eventid\":\"EV-1\"}");
    push(e, 200, "{\"authreply\":\"ar.j.w\"}");
    snprintf(reply, sizeof reply, "{\"token\":\"hdr.%s.sig\"}", seg);
    push(e, 200, reply);
}

static size_t requests(env_t *e)
{
    return fake_transport_request_count(e->fake);
}

/* The number of requests to `path`. */
static size_t requests_to(env_t *e, const char *path)
{
    size_t i, n = 0, total = requests(e);
    for (i = 0; i < total; i++) {
        const fake_captured_request *r = fake_transport_request(e->fake, i);
        if (r != NULL && strcmp(r->path, path) == 0) {
            n++;
        }
    }
    return n;
}

static void assert_one_push_for(env_t *e, const char *scope)
{
    size_t i, n = 0, total = requests(e);
    for (i = 0; i < total; i++) {
        const fake_captured_request *r = fake_transport_request(e->fake, i);
        if (r != NULL && strcmp(r->path, "/api/auth/ext/request") == 0) {
            n++;
            assert_non_null(r->body);
            assert_non_null(strstr((const char *)r->body, scope));
        }
    }
    assert_int_equal((int)n, 1);
}

static void opts_for(hem_defrag_opts *o, env_t *e)
{
    memset(o, 0, sizeof *o);
    o->passphrase = EJWT_FX_PASSPHRASE;
    o->in = e->in;
    o->out = e->out;
    o->err = e->err;
    o->probe = hem_status_probe_ctx;
    o->probe_arg = e->probe_ctx;
    o->wait_attempts = 4;
}

/* --- defrag check -------------------------------------------------------- */

/* `defrag check` against one reply to the check. */
static int check_once(env_t *e, long status, const char *reply)
{
    hem_defrag_opts o;
    int ret;
    env_open(e, "");
    opts_for(&o, e);
    push_login(e);
    push(e, status, reply);
    ret = hem_defrag_check_run(e->ctx, &o);
    env_capture(e);
    return ret;
}

static void test_check_reports(void **state)
{
    env_t e;
    char claim[64];
    const fake_captured_request *r;
    (void)state;

    assert_int_equal(check_once(&e, 200, OAS_REPORT), HEM_DEFRAG_OK);
    assert_non_null(strstr(e.out_text, "used: 114848 bytes, 243 keys\n"));
    assert_non_null(strstr(e.out_text, "deleted: 46 records, 12352 bytes\n"));
    assert_non_null(strstr(e.out_text, "invalid: 0 records failing their "
                                       "check\n"));
    assert_non_null(strstr(e.out_text, "duplicates: 0\n"));
    assert_non_null(strstr(e.out_text, "broken: 0 ranges, 0 bytes\n"));
    assert_non_null(strstr(e.out_text, "reserved: idle\n"));
    assert_non_null(strstr(e.out_text, "reclaimable: yes, 12352 bytes - "
                                       "hem-tool defrag start"));
    assert_int_equal((int)requests(&e), 3);
    assert_int_equal((int)count_token_posts(e.fake), 1);
    scope_claim_of(e.fake, 1, claim, sizeof claim);
    assert_string_equal(claim, "\"system:config\"");
    r = fake_transport_request(e.fake, 2);
    assert_string_equal(r->path, CHECK_PATH);
    assert_int_equal(r->method, EHEM_HTTP_GET);
    env_close(&e);

    assert_int_equal(check_once(&e, 200, NOTHING_REPORT), HEM_DEFRAG_OK);
    assert_non_null(strstr(e.out_text, "reclaimable: no - nothing worth "
                                       "reclaiming\n"));
    env_close(&e);

    assert_int_equal(check_once(&e, 200, INVALID_REPORT),
                     HEM_DEFRAG_CHECK_EXIT_FAULT);
    assert_non_null(strstr(e.out_text, "reclaimable: no - 2 records fail "
                                       "their check; the device refuses a "
                                       "reclaim\n"));
    env_close(&e);

    assert_int_equal(check_once(&e, 200, BROKEN_REPORT),
                     HEM_DEFRAG_CHECK_EXIT_FAULT);
    assert_non_null(strstr(e.out_text, "broken: 1 ranges, 4096 bytes (the "
                                       "keys in them are lost)\n"));
    assert_non_null(strstr(e.out_text, "1 broken ranges: their keys are "
                                       "lost; only a reclaim removes the "
                                       "ranges\n"));
    assert_non_null(strstr(e.out_text, "a reclaim is pending or was "
                                       "interrupted\n"));
    env_close(&e);

    assert_int_equal(check_once(&e, 200, MINIMAL_REPORT), HEM_DEFRAG_OK);
    assert_non_null(strstr(e.out_text, "used: - bytes, 5 keys\n"));
    assert_non_null(strstr(e.out_text, "duplicates: -\n"));
    assert_non_null(strstr(e.out_text, "broken: -\n"));
    assert_non_null(strstr(e.out_text, "reserved: -\n"));
    env_close(&e);
}

static void test_check_statuses(void **state)
{
    env_t e;
    (void)state;

    assert_int_equal(check_once(&e, 409, NULL), HEM_TOOL_EXIT_STATE);
    assert_non_null(strstr(e.err_text, "hem-tool status"));
    env_close(&e);
    assert_int_equal(check_once(&e, 503, NULL), HEM_TOOL_EXIT_STATE);
    assert_non_null(strstr(e.err_text, "free RAM"));
    env_close(&e);
    assert_int_equal(check_once(&e, 403, NULL), HEM_DEFRAG_RUNTIME);
    env_close(&e);
    assert_int_equal(check_once(&e, 500, NULL), HEM_DEFRAG_RUNTIME);
    env_close(&e);
    assert_int_equal(check_once(&e, 200, "{\"keys\":1}"), HEM_DEFRAG_RUNTIME);
    assert_string_equal(e.out_text, "");
    env_close(&e);
}

static void test_check_mobile(void **state)
{
    env_t e;
    hem_defrag_opts o;
    (void)state;

    env_open_mobile(&e, 1, "");
    opts_for(&o, &e);
    o.passphrase = NULL;
    o.mobile = true;
    push_mobile_acquisition(&e);
    push(&e, 200, OAS_REPORT);
    assert_int_equal(hem_defrag_check_run(e.ctx, &o), HEM_DEFRAG_OK);
    assert_one_push_for(&e, "system:config");
    env_close(&e);
}

/* --- defrag start -------------------------------------------------------- */

/* Script: status (uptime 700), login, the check reply, then `rest`
 * (NULL-terminated pairs of status / body are pushed by the caller). */
static void start_prelude(env_t *e, const char *check_reply)
{
    push(e, 200, STATUS_UP(700));
    push_login(e);
    push(e, 200, check_reply);
}

static void test_start_confirmed(void **state)
{
    env_t e;
    hem_defrag_opts o;
    static const char *const order[] = {
        "/api/system/version", STATUS_PATH, "/api/auth/token",
        "/api/auth/token", CHECK_PATH, START_PATH
    };
    size_t i;
    (void)state;

    env_open(&e, "y\n");
    opts_for(&o, &e);
    o.check_firmware = true;
    push(&e, 200, VERSION_131);
    start_prelude(&e, OAS_REPORT);
    push(&e, 202, OAS_REPORT);
    assert_int_equal(hem_defrag_start_run(e.ctx, &o), HEM_DEFRAG_OK);
    env_capture(&e);
    assert_int_equal((int)requests(&e), 6);
    for (i = 0; i < 6; i++) {
        assert_string_equal(fake_transport_request(e.fake, i)->path, order[i]);
    }
    assert_non_null(strstr(e.out_text, "reclaimable: yes, 12352 bytes"));
    assert_non_null(strstr(e.err_text, "REBOOTS"));
    assert_non_null(strstr(e.err_text, "every session token ends"));
    assert_non_null(strstr(e.err_text, "KID, label and material"));
    assert_non_null(strstr(e.err_text, "Encedo recovers the device"));
    assert_non_null(strstr(e.err_text, "reclaim now? [y/N]"));
    assert_non_null(strstr(e.err_text, "restarts"));
    assert_non_null(strstr(e.err_text, "hem-tool defrag check"));
    env_close(&e);
}

static void test_start_declined(void **state)
{
    static const char *const answers[] = { "n\n", "", "yes\n", "\n", "Y\n" };
    size_t i;
    (void)state;

    for (i = 0; i < sizeof answers / sizeof answers[0]; i++) {
        env_t e;
        hem_defrag_opts o;
        env_open(&e, answers[i]);
        opts_for(&o, &e);
        start_prelude(&e, OAS_REPORT);
        assert_int_equal(hem_defrag_start_run(e.ctx, &o),
                         HEM_DEFRAG_START_EXIT_DECLINED);
        assert_int_equal((int)requests_to(&e, START_PATH), 0);
        env_capture(&e);
        assert_non_null(strstr(e.err_text, "declined - nothing was sent"));
        env_close(&e);
    }
}

static void test_start_yes_and_hostname(void **state)
{
    env_t e;
    hem_defrag_opts o;
    (void)state;

    /* --yes, broken 0: no question, the start sent. */
    env_open(&e, "");
    opts_for(&o, &e);
    o.yes = true;
    start_prelude(&e, OAS_REPORT);
    push(&e, 202, OAS_REPORT);
    assert_int_equal(hem_defrag_start_run(e.ctx, &o), HEM_DEFRAG_OK);
    assert_int_equal((int)requests_to(&e, START_PATH), 1);
    env_capture(&e);
    assert_null(strstr(e.err_text, "[y/N]"));
    env_close(&e);

    /* --yes, broken 1: the hostname is still asked; a wrong one -> 3. */
    env_open(&e, "wrong.host\n");
    opts_for(&o, &e);
    o.yes = true;
    start_prelude(&e, BROKEN_REPORT);
    push(&e, 200, CONFIG_HOST);
    assert_int_equal(hem_defrag_start_run(e.ctx, &o),
                     HEM_DEFRAG_START_EXIT_DECLINED);
    assert_int_equal((int)requests_to(&e, CONFIG_PATH), 1);
    assert_int_equal((int)requests_to(&e, START_PATH), 0);
    env_capture(&e);
    assert_non_null(strstr(e.err_text, "LOST for good"));
    assert_non_null(strstr(e.err_text, "type the device hostname "
                                       "('my.ence.do')"));
    assert_non_null(strstr(e.err_text, "--yes does not skip"));
    env_close(&e);

    /* ... the right one -> the start. */
    env_open(&e, "my.ence.do\n");
    opts_for(&o, &e);
    o.yes = true;
    start_prelude(&e, BROKEN_REPORT);
    push(&e, 200, CONFIG_HOST);
    push(&e, 202, BROKEN_REPORT);
    assert_int_equal(hem_defrag_start_run(e.ctx, &o), HEM_DEFRAG_OK);
    assert_int_equal((int)requests_to(&e, START_PATH), 1);
    assert_int_equal((int)count_token_posts(e.fake), 1);
    env_close(&e);

    /* Without --yes the y/N is not asked instead of the hostname. */
    env_open(&e, "y\n");
    opts_for(&o, &e);
    start_prelude(&e, BROKEN_REPORT);
    push(&e, 200, CONFIG_HOST);
    assert_int_equal(hem_defrag_start_run(e.ctx, &o),
                     HEM_DEFRAG_START_EXIT_DECLINED);
    assert_int_equal((int)requests_to(&e, START_PATH), 0);
    env_close(&e);
}

static void test_start_nothing_and_refusals(void **state)
{
    env_t e;
    hem_defrag_opts o;
    (void)state;

    /* Nothing reclaimable: 0, nothing sent, no question. */
    env_open(&e, "");
    opts_for(&o, &e);
    start_prelude(&e, NOTHING_REPORT);
    assert_int_equal(hem_defrag_start_run(e.ctx, &o), HEM_DEFRAG_OK);
    assert_int_equal((int)requests_to(&e, START_PATH), 0);
    env_capture(&e);
    assert_non_null(strstr(e.err_text, "nothing to reclaim"));
    assert_null(strstr(e.err_text, "[y/N]"));
    env_close(&e);

    /* Failing records: the device would refuse - 16, nothing sent. */
    env_open(&e, "y\n");
    opts_for(&o, &e);
    start_prelude(&e, INVALID_REPORT);
    assert_int_equal(hem_defrag_start_run(e.ctx, &o), HEM_TOOL_EXIT_STATE);
    assert_int_equal((int)requests_to(&e, START_PATH), 0);
    env_capture(&e);
    assert_non_null(strstr(e.err_text, "2 records fail their check"));
    env_close(&e);

    /* The start answers 200: nothing to reclaim after all. */
    env_open(&e, "y\n");
    opts_for(&o, &e);
    start_prelude(&e, OAS_REPORT);
    push(&e, 200, NOTHING_REPORT);
    assert_int_equal(hem_defrag_start_run(e.ctx, &o), HEM_DEFRAG_OK);
    env_capture(&e);
    assert_non_null(strstr(e.err_text, "nothing to reclaim"));
    env_close(&e);

    /* The start answers 409 with the report. */
    env_open(&e, "y\n");
    opts_for(&o, &e);
    start_prelude(&e, OAS_REPORT);
    push(&e, 409, INVALID_REPORT);
    assert_int_equal(hem_defrag_start_run(e.ctx, &o), HEM_TOOL_EXIT_STATE);
    env_capture(&e);
    assert_non_null(strstr(e.err_text, "2 records"));
    env_close(&e);

    /* 503. */
    env_open(&e, "y\n");
    opts_for(&o, &e);
    start_prelude(&e, OAS_REPORT);
    push(&e, 503, NULL);
    assert_int_equal(hem_defrag_start_run(e.ctx, &o), HEM_TOOL_EXIT_STATE);
    env_close(&e);

    /* The check itself refused (409). */
    env_open(&e, "y\n");
    opts_for(&o, &e);
    push(&e, 200, STATUS_UP(700));
    push_login(&e);
    push(&e, 409, NULL);
    assert_int_equal(hem_defrag_start_run(e.ctx, &o), HEM_TOOL_EXIT_STATE);
    assert_int_equal((int)requests_to(&e, START_PATH), 0);
    env_close(&e);
}

/* --wait over the probe's own device: `first` and `second` are its replies
 * (NULL = no answer at all). */
static int start_wait(const char *first, const char *second, env_t *e)
{
    hem_defrag_opts o;
    int ret;
    env_open(e, "y\n");
    opts_for(&o, e);
    o.wait = true;
    start_prelude(e, OAS_REPORT);
    push(e, 202, OAS_REPORT);
    if (first != NULL) {
        push_to(e->probe_fake, 200, first);
    }
    if (second != NULL) {
        push_to(e->probe_fake, 200, second);
    }
    ret = hem_defrag_start_run(e->ctx, &o);
    env_capture(e);
    return ret;
}

static void test_start_wait(void **state)
{
    env_t e;
    (void)state;

    /* Back (a lower uptime), the storage not locked. */
    assert_int_equal(start_wait(STATUS_UP(2), STATUS_UP(3), &e),
                     HEM_DEFRAG_OK);
    assert_non_null(strstr(e.err_text, "device back after"));
    assert_int_equal((int)fake_transport_request_count(e.probe_fake), 2);
    env_close(&e);

    /* Back with the key storage locked. */
    assert_int_equal(start_wait(STATUS_UP(2),
                                "{\"ctx\":0,\"uptime\":3,\"temp\":31,"
                                "\"fls_state\":0,\"defrag\":\"service\"}", &e),
                     HEM_DEFRAG_START_EXIT_SERVICE);
    assert_non_null(strstr(e.err_text, "only Encedo can recover it"));
    env_close(&e);

    /* A broken key chain reported after the restart: a warning, still 0. */
    assert_int_equal(start_wait(STATUS_UP(2),
                                "{\"ctx\":0,\"uptime\":3,\"temp\":31,"
                                "\"fls_state\":0,\"keystore\":\"broken\"}", &e),
                     HEM_DEFRAG_OK);
    assert_non_null(strstr(e.err_text, "keystore: broken"));
    env_close(&e);

    /* No answer within the attempts. */
    assert_int_equal(start_wait(NULL, NULL, &e),
                     HEM_DEFRAG_START_EXIT_TIMEOUT);
    assert_non_null(strstr(e.err_text, "did not answer again"));
    env_close(&e);
}

static void test_start_mobile_one_push(void **state)
{
    env_t e;
    hem_defrag_opts o;
    (void)state;

    env_open_mobile(&e, 1, "my.ence.do\n");
    opts_for(&o, &e);
    o.passphrase = NULL;
    o.mobile = true;
    push(&e, 200, STATUS_UP(700));
    push_mobile_acquisition(&e);
    push(&e, 200, BROKEN_REPORT);
    push(&e, 200, CONFIG_HOST);
    push(&e, 202, BROKEN_REPORT);
    assert_int_equal(hem_defrag_start_run(e.ctx, &o), HEM_DEFRAG_OK);
    assert_one_push_for(&e, "system:config");
    assert_int_equal((int)requests_to(&e, CHECK_PATH), 1);
    assert_int_equal((int)requests_to(&e, CONFIG_PATH), 1);
    assert_int_equal((int)requests_to(&e, START_PATH), 1);
    env_close(&e);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_check_reports),
        cmocka_unit_test(test_check_statuses),
        cmocka_unit_test(test_check_mobile),
        cmocka_unit_test(test_start_confirmed),
        cmocka_unit_test(test_start_declined),
        cmocka_unit_test(test_start_yes_and_hostname),
        cmocka_unit_test(test_start_nothing_and_refusals),
        cmocka_unit_test(test_start_wait),
        cmocka_unit_test(test_start_mobile_one_push),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}
