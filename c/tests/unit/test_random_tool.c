/*
 * test_random_tool.c — the hem-tool `random` subcommand (hem-tool-core
 * random.c) driven offline through the fake transport.
 *
 * verifies: REQ-TOOL-010 (SDK 2.0 / firmware 1.3.x: `random 20` is login +
 *           ONE GET /api/crypto/random/20 under a keymgmt:search token -
 *           no key is created, used or deleted - and prints 40 hex chars +
 *           newline; --raw writes exactly N bytes; rev 3: N=8192 is one
 *           request; N=0 / N>8192 / non-numeric / missing passphrase → exit 2 with
 *           zero transport calls; device 500 and a short `rnd` → exit 1
 *           with the SDK's report; `--kid` removed: test_registry.c),
 *           REQ-TOOL-032 (a device 409 → exit 16 with the state line)
 */
#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <cmocka.h>

#include "ehem/ehem.h"
#include "ehem/auth.h"
#include "proto_auth.h"
#include "ejwt.h"
#include "transport.h"
#include "fake_transport.h"
#include "fixtures/ejwt_login_vector.h"

#include "random.h"
#include "tool_auth.h"

#define CHALLENGE_JSON \
    "{\"eid\":\"" EJWT_FX_EID "\",\"spk\":\"" EJWT_FX_SPK "\"," \
    "\"jti\":\"" EJWT_FX_JTI "\",\"exp\":2000000000,\"lbl\":\"alice\"}"

#define FAST_KDF_ITERS 1000

static int64_t g_now;
static int64_t test_now_fn(void) { return g_now; }

static void set_now(int64_t now)
{
    g_now = now;
    ehem_auth_test_set_clock(test_now_fn);
    ehem_auth_test_set_kdf_iters(FAST_KDF_ITERS);
}

static ehem_ctx *ctx_with(ehem_transport *fake)
{
    ehem_options opts;
    ehem_ctx *ctx = NULL;
    ehem_options_init(&opts);
    opts.transport = fake;
    assert_int_equal(ehem_ctx_create("https://hem.local", &opts, &ctx), EHEM_OK);
    return ctx;
}

static void push_login(ehem_transport *fake, const char *tag)
{
    char payload[96], seg[160], resp[768];
    int m;
    size_t sn;
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  CHALLENGE_JSON), 0);
    m = snprintf(payload, sizeof payload, "{\"exp\":%lld,\"k\":\"%s\"}",
                 (long long)(EJWT_FX_NOW + 100000), tag);
    sn = ehem_b64url_encode((const uint8_t *)payload, (size_t)m, seg, sizeof seg);
    assert_int_not_equal(sn, (size_t)-1);
    snprintf(resp, sizeof resp, "{\"token\":\"hdr.%s.sig\"}", seg);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, resp), 0);
}

#define TEST_KID "09bd0958e1499ecfd51ea62a3f49a84c"

/* Queue the firmware 1.3.x reply {"rnd":"<base64 of n bytes of fill>"}. */
static void push_rnd(ehem_transport *fake, size_t n, uint8_t fill)
{
    static uint8_t raw[8192];
    static char b64[11000], resp[11100];
    size_t m;

    assert_true(n <= sizeof raw);
    memset(raw, fill, n);
    m = ehem_b64_std_encode(raw, n, b64, sizeof b64);
    assert_int_not_equal(m, (size_t)-1);
    snprintf(resp, sizeof resp, "{\"rnd\":\"%s\"}", b64);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, resp), 0);
}

/* Read everything a tmpfile collected. */
static size_t slurp(FILE *f, char *buf, size_t cap)
{
    size_t n;
    rewind(f);
    n = fread(buf, 1, cap - 1, f);
    buf[n] = '\0';
    return n;
}

/* True when request `i` is the token POST whose eJWT payload names `scope`. */
static int token_scope_is(ehem_transport *fake, size_t i, const char *scope)
{
    const fake_captured_request *r = fake_transport_request(fake, i);
    const char *q, *d1, *d2;
    char ejwt[1024], payload[1024], want[128];
    uint8_t raw[1024];
    size_t len, n;

    if (r == NULL || r->body == NULL ||
        strcmp(r->path, "/api/auth/token") != 0) {
        return 0;
    }
    q = strstr((const char *)r->body, "{\"auth\":\"");
    if (q == NULL) {
        return 0;
    }
    q += 9;
    len = strcspn(q, "\"");
    if (len >= sizeof ejwt) {
        return 0;
    }
    memcpy(ejwt, q, len);
    ejwt[len] = '\0';
    d1 = strchr(ejwt, '.');
    d2 = (d1 != NULL) ? strchr(d1 + 1, '.') : NULL;
    if (d2 == NULL) {
        return 0;
    }
    n = ehem_b64url_decode(d1 + 1, (size_t)(d2 - (d1 + 1)), raw, sizeof raw);
    if (n == (size_t)-1 || n >= sizeof payload) {
        return 0;
    }
    memcpy(payload, raw, n);
    payload[n] = '\0';
    snprintf(want, sizeof want, "\"scope\":\"%s\"", scope);
    return strstr(payload, want) != NULL;
}

/* No captured request touches /api/keymgmt/. */
static int no_keymgmt(ehem_transport *fake)
{
    for (size_t i = 0; i < fake_transport_request_count(fake); i++) {
        if (strncmp(fake_transport_request(fake, i)->path,
                    "/api/keymgmt/", 13) == 0) {
            return 0;
        }
    }
    return 1;
}

typedef struct {
    int    ret;
    char   out[17000];
    size_t out_len;
    char   err[1024];
    size_t requests;
} rnd_result;

/* Run hem_random_run with the scripted fake; `raw` per the CLI. */
static void run_random(rnd_result *r, ehem_transport *fake,
                       const char *passphrase, const char *count, int raw)
{
    ehem_ctx *ctx = ctx_with(fake);
    FILE *out = tmpfile();
    FILE *err = tmpfile();
    hem_random_opts o;

    assert_non_null(out);
    assert_non_null(err);
    memset(&o, 0, sizeof o);
    o.passphrase = passphrase;
    o.count_arg  = count;
    o.raw        = raw;
    o.out        = out;
    o.err        = err;

    memset(r, 0, sizeof *r);
    r->ret = hem_random_run(ctx, &o);
    r->out_len = slurp(out, r->out, sizeof r->out);
    slurp(err, r->err, sizeof r->err);
    r->requests = fake_transport_request_count(fake);

    fclose(out);
    fclose(err);
    ehem_ctx_destroy(ctx);
}

/* -------------------------------------------------------------------------- */

static void test_random_hex_output(void **state)
{
    (void)state;
    rnd_result r;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "t1");
    push_rnd(fake, 20, 0xab);

    run_random(&r, fake, EJWT_FX_PASSPHRASE, "20", 0);
    assert_int_equal(r.ret, HEM_RANDOM_OK);

    /* 40 hex chars + newline. */
    assert_int_equal((int)strlen(r.out), 41);
    assert_memory_equal(r.out, "abababababababababababababababababababab\n", 41);
    assert_string_equal(r.err, "");

    /* challenge + token (scope keymgmt:search) + ONE random GET; no key. */
    assert_int_equal((int)r.requests, 3);
    assert_true(token_scope_is(fake, 1, "keymgmt:search"));
    const fake_captured_request *g = fake_transport_request(fake, 2);
    assert_int_equal(g->method, EHEM_HTTP_GET);
    assert_string_equal(g->path, "/api/crypto/random/20");
    assert_true(no_keymgmt(fake));

    fake_transport_free(fake);
}

static void test_random_raw_output(void **state)
{
    (void)state;
    rnd_result r;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "t2");
    push_rnd(fake, 9, 0x77);

    run_random(&r, fake, EJWT_FX_PASSPHRASE, "9", 1);
    assert_int_equal(r.ret, HEM_RANDOM_OK);
    assert_int_equal((int)r.out_len, 9);          /* exactly N bytes, no newline */
    for (int i = 0; i < 9; i++) {
        assert_int_equal((uint8_t)r.out[i], 0x77);
    }
    fake_transport_free(fake);
}

/* The maximum N = 8192 is one request (EHEM_RANDOM_MAX_PER_REQUEST).
 * verifies: REQ-TOOL-010 rev 3 */
static void test_random_max_one_request(void **state)
{
    (void)state;
    rnd_result r;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "t3");
    push_rnd(fake, 8192, 0x5a);

    run_random(&r, fake, EJWT_FX_PASSPHRASE, "8192", 1);
    assert_int_equal(r.ret, HEM_RANDOM_OK);
    assert_int_equal((int)r.out_len, 8192);
    assert_int_equal((int)r.requests, 3);
    assert_string_equal(fake_transport_request(fake, 2)->path,
                        "/api/crypto/random/8192");
    fake_transport_free(fake);
}

static void test_random_usage_errors_no_io(void **state)
{
    (void)state;
    rnd_result r;
    set_now(EJWT_FX_NOW);
    static const char *bad_counts[] = { NULL, "", "0", "8193", "12x", "-4" };

    for (size_t i = 0; i < sizeof bad_counts / sizeof bad_counts[0]; i++) {
        ehem_transport *fake = fake_transport_new();
        assert_non_null(fake);
        run_random(&r, fake, EJWT_FX_PASSPHRASE, bad_counts[i], 0);
        assert_int_equal(r.ret, HEM_RANDOM_USAGE);
        assert_int_equal((int)r.requests, 0);
        fake_transport_free(fake);
    }

    /* Missing passphrase. */
    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    run_random(&r, fake, NULL, "16", 0);
    assert_int_equal(r.ret, HEM_RANDOM_USAGE);
    assert_int_equal((int)r.requests, 0);
    fake_transport_free(fake);
}

/* Device 409 (self-test failure / busy) → STATE: exit 16 with the state
 * line (REQ-TOOL-032); 500 (DRBG failure) → DEVICE, a reply one byte short →
 * PROTOCOL: exit 1; nothing on stdout in every case. */
static void test_random_device_errors(void **state)
{
    (void)state;
    rnd_result r;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "t5");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 409, NULL), 0);
    run_random(&r, fake, EJWT_FX_PASSPHRASE, "8", 0);
    assert_int_equal(r.ret, HEM_TOOL_EXIT_STATE);
    assert_int_equal(HEM_TOOL_EXIT_STATE, 16);
    assert_non_null(strstr(r.err, "EHEM_ERR_STATE"));
    assert_non_null(strstr(r.err, "current state"));
    assert_non_null(strstr(r.err, "hem-tool status"));
    assert_int_equal((int)r.out_len, 0);
    fake_transport_free(fake);

    fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "t6");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 500, NULL), 0);
    run_random(&r, fake, EJWT_FX_PASSPHRASE, "8", 0);
    assert_int_equal(r.ret, HEM_RANDOM_RUNTIME);
    assert_non_null(strstr(r.err, "EHEM_ERR_DEVICE"));
    assert_int_equal((int)r.out_len, 0);
    fake_transport_free(fake);

    fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "t7");
    push_rnd(fake, 7, 0x33);                    /* 8 asked, 7 delivered */
    run_random(&r, fake, EJWT_FX_PASSPHRASE, "8", 0);
    assert_int_equal(r.ret, HEM_RANDOM_RUNTIME);
    assert_non_null(strstr(r.err, "EHEM_ERR_PROTOCOL"));
    assert_int_equal((int)r.out_len, 0);
    fake_transport_free(fake);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_random_hex_output),
        cmocka_unit_test(test_random_raw_output),
        cmocka_unit_test(test_random_max_one_request),
        cmocka_unit_test(test_random_usage_errors_no_io),
        cmocka_unit_test(test_random_device_errors),
    };
    if (ehem_global_init() != EHEM_OK) {
        return 1;
    }
    int failed = cmocka_run_group_tests(tests, NULL, NULL);
    ehem_global_cleanup();
    return failed;
}
