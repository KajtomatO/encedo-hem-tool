/*
 * test_otp_tool.c — hem-tool `otp code`, `otp verify` and `otp derive`
 * (hem-tool-core otp_cmd.c) driven offline through the fake transport, with
 * the firmware 1.3.x replies shaped as the SDK's tests/unit/test_otp.c
 * (POST /api/crypto/hmac/otp) and tests/unit/test_keymgmt.c (POST
 * /api/keymgmt/derive).
 *
 * verifies: REQ-TOOL-048 (`otp code KID` sends exactly {kid, mode:"TOTP"}
 *           and prints `287082\n`; --time 1111111109 --period 60 --digits 8
 *           sends {kid, mode, digits:8, period:60, time} and prints
 *           04193056; --counter 0 sends {kid, mode:"HOTP", counter:0} and
 *           prints 755224; --time now sends the injected host clock; the
 *           listed parameter refusals and a 31-char KID -> 2 with zero
 *           requests; 400 -> 1 "rejected", 404 -> 1 naming the KID, a
 *           device-clock 409 -> 16 with the checkin line, a step other than
 *           the one requested -> 1 with empty stdout; the code never on
 *           stderr; --mobile one push for keymgmt:use:<KID>; http:// -> 2;
 *           a 1.2.x firmware -> 15 after one request),
 *           REQ-TOOL-049 (`otp verify` sends {..., code, window} with the
 *           default window 1; `step: S` on a match, the next HOTP counter
 *           named; {"verified":false} -> 3; a step outside the window -> 1;
 *           --last-step: S <= M -> 4, S > M -> 0; 12345 / 1234567 / 12345a
 *           / empty / 6 digits with --digits 8 / --window 11 / a missing
 *           --in -> 2 with zero requests; CR LF accepted; --in FILE; the
 *           code never on stdout or stderr),
 *           REQ-TOOL-050 (`otp derive` sends exactly {kid, label, type:
 *           "SHA1", pubkey, hkdf_salt} / ext_kid / neither, never mode or
 *           return_pubkey, one login for keymgmt:gen; stdout the KID; a
 *           record-carrying reply prints the KID only; both peers, no
 *           label, a 65-char label, an empty or 68-byte peer file, a
 *           129-byte salt, an empty salt, --descr EXTAIDx, a 31-char KID ->
 *           2 with zero requests; 406 -> 1 "cannot derive", 409 -> 16
 *           "already exists", 400 -> 1),
 *           REQ-TOOL-033 (one acquisition per command),
 *           REQ-TOOL-037 (a device 400 is exit 1, not 2)
 */
#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <cmocka.h>

#include "ehem/ehem.h"
#include "ehem/auth.h"
#include "ehem/crypto.h"
#include "otp_cmd.h"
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

#define KID  "09bd0958e1499ecfd51ea62a3f49a84c"
#define KID2 "5f1e2d3c4b5a69788796a5b4c3d2e1f0"
#define NEW_KID "0123456789abcdef0123456789abcdef"
#define OTP_PATH "/api/crypto/hmac/otp"
#define DERIVE_PATH "/api/keymgmt/derive"
#define B64_32 "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
#define VERSION_131 "{\"hwv\":\"PPA rev 2.2\",\"fwv\":\"Encedo nGINE FW v1.3.1\"," \
                    "\"blv\":\"Encedo nGINE BL v1.1.0\"}"
#define VERSION_122 "{\"hwv\":\"PPA rev 2.2\",\"fwv\":\"Encedo nGINE FW v1.2.2\"," \
                    "\"blv\":\"Encedo nGINE BL v1.1.0\"}"

/* --- plumbing ------------------------------------------------------------ */

static int64_t g_now;
static int64_t test_now_fn(void) { return g_now; }
static time_t host_clock(void) { return (time_t)1111111109; }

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

static char g_dir[256];

static const char *path_in_dir(const char *name, char *buf, size_t cap)
{
    snprintf(buf, cap, "%s/hem-otp-%s", g_dir, name);
    return buf;
}

static void write_path(const char *path, const void *data, size_t n)
{
    FILE *f = fopen(path, "wb");
    assert_non_null(f);
    if (n > 0) {
        assert_int_equal(fwrite(data, 1, n, f), n);
    }
    fclose(f);
}

typedef struct {
    ehem_transport *fake;
    ehem_ctx       *ctx;
    FILE           *out, *err;
    char           *out_text, *err_text;
} env_t;

static void env_open_url(env_t *e, int mobile, const char *url)
{
    ehem_options opts;
    memset(e, 0, sizeof *e);
    g_now = EJWT_FX_NOW;
    ehem_auth_test_set_clock(test_now_fn);
    ehem_auth_test_set_kdf_iters(1000);
    e->fake = fake_transport_new();
    assert_non_null(e->fake);
    ehem_options_init(&opts);
    opts.transport = e->fake;
    if (mobile) {
        opts.confirm_timeout_ms = 2000;
    }
    assert_int_equal(ehem_ctx_create(url, &opts, &e->ctx), EHEM_OK);
    e->out = tmpfile();
    e->err = tmpfile();
    assert_non_null(e->out);
    assert_non_null(e->err);
}

static void env_open(env_t *e)
{
    env_open_url(e, 0, "https://hem.local");
}

/* Capture stdout / stderr after a run. */
static void env_capture(env_t *e)
{
    e->out_text = slurp(e->out);
    e->err_text = slurp(e->err);
}

static void env_close(env_t *e)
{
    free(e->out_text);
    free(e->err_text);
    fclose(e->out);
    fclose(e->err);
    ehem_ctx_destroy(e->ctx);
    fake_transport_free(e->fake);
}

static void push(env_t *e, long status, const char *body)
{
    assert_int_equal(fake_transport_push_response(e->fake, EHEM_OK, status,
                                                  body), 0);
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

/* One full mobile bearer acquisition (test_tool_auth.c's sequence). */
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

/* The body of request `i`, which must go to `path`. */
static const char *body_of(env_t *e, size_t i, const char *path)
{
    const fake_captured_request *r = fake_transport_request(e->fake, i);
    assert_non_null(r);
    assert_string_equal(r->path, path);
    assert_non_null(r->body);
    return (const char *)r->body;
}

/* The ext/request (the push) carries `scope`; exactly one push. */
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

static void otp_defaults(hem_otp_opts *o, env_t *e)
{
    memset(o, 0, sizeof *o);
    o->passphrase = EJWT_FX_PASSPHRASE;
    o->kid = KID;
    o->out = e->out;
    o->err = e->err;
}

/* --- otp code ------------------------------------------------------------ */

/* Run `otp code` against one device reply; the body sent in *body. */
static int code_once(hem_otp_opts *o, long status, const char *reply,
                     char *body, size_t cap, env_t *e)
{
    int ret;
    env_open(e);
    o->out = e->out;
    o->err = e->err;
    push_login(e);
    push(e, status, reply);
    ret = hem_otp_code_run(e->ctx, o);
    env_capture(e);
    if (body != NULL) {
        assert_true(requests(e) >= 3);
        snprintf(body, cap, "%s", body_of(e, 2, OTP_PATH));
    }
    return ret;
}

static void test_code_bodies(void **state)
{
    env_t e = { 0 };
    hem_otp_opts o;
    char body[512], claim[128];
    (void)state;

    /* TOTP on the device clock: {kid, mode} only. */
    otp_defaults(&o, &e);
    assert_int_equal(code_once(&o, 200, "{\"code\":\"287082\",\"step\":59321000}",
                               body, sizeof body, &e), HEM_OTP_OK);
    assert_string_equal(body, "{\"kid\":\"" KID "\",\"mode\":\"TOTP\"}");
    assert_string_equal(e.out_text, "287082\n");
    assert_null(strstr(e.err_text, "287082"));      /* never on stderr */
    assert_non_null(strstr(e.err_text, "TOTP step 59321000 (period 30 s, "
                                       "device clock)"));
    assert_int_equal((int)count_token_posts(e.fake), 1);
    scope_claim_of(e.fake, 1, claim, sizeof claim);
    assert_string_equal(claim, "\"keymgmt:use:" KID "\"");
    env_close(&e);

    /* TOTP at a fixed time, period 60, 8 digits. */
    otp_defaults(&o, &e);
    o.time = "1111111109";
    o.period = "60";
    o.digits = "8";
    assert_int_equal(code_once(&o, 200, "{\"code\":\"04193056\",\"step\":18518518}",
                               body, sizeof body, &e), HEM_OTP_OK);
    assert_string_equal(body, "{\"kid\":\"" KID "\",\"mode\":\"TOTP\","
                              "\"digits\":8,\"period\":60,\"time\":1111111109}");
    assert_string_equal(e.out_text, "04193056\n");
    env_close(&e);

    /* HOTP counter 0 (RFC 4226 appendix D). */
    otp_defaults(&o, &e);
    o.counter = "0";
    assert_int_equal(code_once(&o, 200, "{\"code\":\"755224\",\"step\":0}",
                               body, sizeof body, &e), HEM_OTP_OK);
    assert_string_equal(body, "{\"kid\":\"" KID "\",\"mode\":\"HOTP\","
                              "\"counter\":0}");
    assert_string_equal(e.out_text, "755224\n");
    assert_non_null(strstr(e.err_text, "HOTP counter 0"));
    env_close(&e);

    /* --time now: the host clock (injected) is sent. */
    otp_defaults(&o, &e);
    o.time = "now";
    o.clock = host_clock;
    assert_int_equal(code_once(&o, 200, "{\"code\":\"081804\",\"step\":37037036}",
                               body, sizeof body, &e), HEM_OTP_OK);
    assert_string_equal(body, "{\"kid\":\"" KID "\",\"mode\":\"TOTP\","
                              "\"time\":1111111109}");
    assert_string_equal(e.out_text, "081804\n");
    env_close(&e);

    /* --time now on the real host clock: between the reads before / after. */
    {
        time_t before = time(NULL), after;
        unsigned long long sent = 0;
        char reply[96];
        const char *t;
        otp_defaults(&o, &e);
        o.time = "now";
        snprintf(reply, sizeof reply, "{\"code\":\"123456\",\"step\":%lld}",
                 (long long)(before / 30));
        env_open(&e);
        o.out = e.out;
        o.err = e.err;
        push_login(&e);
        push(&e, 200, reply);
        (void)hem_otp_code_run(e.ctx, &o);
        after = time(NULL);
        env_capture(&e);
        t = strstr(body_of(&e, 2, OTP_PATH), "\"time\":");
        assert_non_null(t);
        sent = strtoull(t + 7, NULL, 10);
        assert_true(sent >= (unsigned long long)before &&
                    sent <= (unsigned long long)after);
        env_close(&e);
    }

    /* The largest counter the device library takes is sent. */
    otp_defaults(&o, &e);
    o.counter = "9007199254740991";
    assert_int_equal(code_once(&o, 200, "{\"code\":\"123456\",\"step\":"
                                        "9007199254740991}",
                               body, sizeof body, &e), HEM_OTP_OK);
    env_close(&e);
}

static void test_code_refusals(void **state)
{
    static const struct {
        const char *counter, *time, *period, *digits, *kid;
    } bad[] = {
        { "1", "5", NULL, NULL, NULL },
        { "1", NULL, "30", NULL, NULL },
        { NULL, NULL, NULL, "7", NULL },
        { NULL, NULL, "14", NULL, NULL },
        { NULL, NULL, "301", NULL, NULL },
        { "9007199254740992", NULL, NULL, NULL, NULL },
        { "-1", NULL, NULL, NULL, NULL },
        { "12x", NULL, NULL, NULL, NULL },
        { "", NULL, NULL, NULL, NULL },
        { " 1", NULL, NULL, NULL, NULL },
        { NULL, "yesterday", NULL, NULL, NULL },
        { NULL, "9007199254740992", NULL, NULL, NULL },
        { NULL, NULL, NULL, NULL, "09bd0958e1499ecfd51ea62a3f49a84" },
    };
    size_t i;
    (void)state;

    for (i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        env_t e = { 0 };
        hem_otp_opts o;
        env_open(&e);
        otp_defaults(&o, &e);
        o.counter = bad[i].counter;
        o.time = bad[i].time;
        o.period = bad[i].period;
        o.digits = bad[i].digits;
        if (bad[i].kid != NULL) {
            o.kid = bad[i].kid;
        }
        o.check_firmware = true;     /* not even the version read goes out */
        assert_int_equal(hem_otp_code_run(e.ctx, &o), HEM_OTP_USAGE);
        assert_int_equal((int)requests(&e), 0);
        env_capture(&e);
        assert_non_null(strstr(e.err_text, "error: "));
        env_close(&e);
    }
}

static void test_code_statuses(void **state)
{
    env_t e = { 0 };
    hem_otp_opts o;
    (void)state;

    otp_defaults(&o, &e);
    assert_int_equal(code_once(&o, 400, NULL, NULL, 0, &e), HEM_OTP_RUNTIME);
    assert_non_null(strstr(e.err_text, "rejected"));
    assert_non_null(strstr(e.err_text, "SHA1"));
    env_close(&e);

    otp_defaults(&o, &e);
    assert_int_equal(code_once(&o, 404, NULL, NULL, 0, &e), HEM_OTP_RUNTIME);
    assert_non_null(strstr(e.err_text, KID));
    env_close(&e);

    otp_defaults(&o, &e);            /* TOTP on the device clock */
    assert_int_equal(code_once(&o, 409, NULL, NULL, 0, &e), HEM_TOOL_EXIT_STATE);
    assert_non_null(strstr(e.err_text, "hem-tool checkin"));
    assert_non_null(strstr(e.err_text, "--time now"));
    env_close(&e);

    otp_defaults(&o, &e);            /* HOTP: no clock line */
    o.counter = "3";
    assert_int_equal(code_once(&o, 409, NULL, NULL, 0, &e), HEM_TOOL_EXIT_STATE);
    assert_null(strstr(e.err_text, "checkin"));
    env_close(&e);

    otp_defaults(&o, &e);
    assert_int_equal(code_once(&o, 406, NULL, NULL, 0, &e), HEM_OTP_RUNTIME);
    env_close(&e);

    /* A step other than the one requested: refused, nothing printed. */
    otp_defaults(&o, &e);
    o.counter = "0";
    assert_int_equal(code_once(&o, 200, "{\"code\":\"755224\",\"step\":1}",
                               NULL, 0, &e), HEM_OTP_RUNTIME);
    assert_string_equal(e.out_text, "");
    assert_null(strstr(e.err_text, "755224"));
    env_close(&e);
}

static void test_code_mobile_http_firmware(void **state)
{
    env_t e = { 0 };
    hem_otp_opts o;
    (void)state;

    /* --mobile: one push for keymgmt:use:<KID>. */
    env_open_url(&e, 1, "https://hem.local");
    otp_defaults(&o, &e);
    o.passphrase = NULL;
    o.mobile = true;
    push_mobile_acquisition(&e);
    push(&e, 200, "{\"code\":\"287082\",\"step\":59321000}");
    assert_int_equal(hem_otp_code_run(e.ctx, &o), HEM_OTP_OK);
    assert_one_push_for(&e, "keymgmt:use:" KID);
    env_capture(&e);
    assert_string_equal(e.out_text, "287082\n");
    env_close(&e);

    /* http://: the device library refuses before any request -> 2. */
    env_open_url(&e, 0, "http://hem.local");
    otp_defaults(&o, &e);
    assert_int_equal(hem_otp_code_run(e.ctx, &o), HEM_OTP_USAGE);
    assert_int_equal((int)requests(&e), 0);
    env_close(&e);

    /* The firmware check: 1.3.1 goes on, 1.2.2 ends with 15. */
    env_open(&e);
    otp_defaults(&o, &e);
    o.check_firmware = true;
    push(&e, 200, VERSION_131);
    push_login(&e);
    push(&e, 200, "{\"code\":\"287082\",\"step\":59321000}");
    assert_int_equal(hem_otp_code_run(e.ctx, &o), HEM_OTP_OK);
    assert_string_equal(fake_transport_request(e.fake, 0)->path,
                        "/api/system/version");
    env_close(&e);

    env_open(&e);
    otp_defaults(&o, &e);
    o.check_firmware = true;
    push(&e, 200, VERSION_122);
    assert_int_equal(hem_otp_code_run(e.ctx, &o), HEM_TOOL_EXIT_FIRMWARE);
    assert_int_equal((int)requests(&e), 1);
    env_close(&e);
}

/* --- otp verify ---------------------------------------------------------- */

/* Run `otp verify` with `stdin_text` against one reply (status 0 = none
 * scripted: a usage run). */
static int verify_once(hem_otp_opts *o, const char *stdin_text, long status,
                       const char *reply, char *body, size_t cap, env_t *e)
{
    FILE *in = file_with(stdin_text);
    int ret;
    env_open(e);
    o->out = e->out;
    o->err = e->err;
    o->in = in;
    if (status != 0) {
        push_login(e);
        push(e, status, reply);
    }
    ret = hem_otp_verify_run(e->ctx, o);
    env_capture(e);
    if (body != NULL) {
        assert_true(requests(e) >= 3);
        snprintf(body, cap, "%s", body_of(e, 2, OTP_PATH));
    }
    fclose(in);
    o->in = NULL;
    return ret;
}

static void test_verify_bodies(void **state)
{
    env_t e = { 0 };
    hem_otp_opts o;
    char body[512];
    (void)state;

    /* TOTP, exact step (window 0), 8 digits. */
    otp_defaults(&o, &e);
    o.time = "59";
    o.digits = "8";
    o.window = "0";
    assert_int_equal(verify_once(&o, "94287082\n", 200,
                                 "{\"verified\":true,\"step\":1}",
                                 body, sizeof body, &e), HEM_OTP_OK);
    assert_string_equal(body, "{\"kid\":\"" KID "\",\"mode\":\"TOTP\","
                              "\"digits\":8,\"time\":59,\"code\":\"94287082\","
                              "\"window\":0}");
    assert_string_equal(e.out_text, "step: 1\n");
    assert_non_null(strstr(e.err_text, "verified at TOTP step 1"));
    assert_null(strstr(e.err_text, "94287082"));
    env_close(&e);

    /* HOTP, the default window 1; the next counter named. */
    otp_defaults(&o, &e);
    o.counter = "5";
    assert_int_equal(verify_once(&o, "123456", 200,
                                 "{\"verified\":true,\"step\":6}",
                                 body, sizeof body, &e), HEM_OTP_OK);
    assert_string_equal(body, "{\"kid\":\"" KID "\",\"mode\":\"HOTP\","
                              "\"counter\":5,\"code\":\"123456\","
                              "\"window\":1}");
    assert_string_equal(e.out_text, "step: 6\n");
    assert_non_null(strstr(e.err_text, "counter 7"));
    assert_null(strstr(e.err_text, "123456"));
    env_close(&e);

    /* CR LF line ending accepted. */
    otp_defaults(&o, &e);
    o.counter = "5";
    assert_int_equal(verify_once(&o, "123456\r\n", 200,
                                 "{\"verified\":true,\"step\":6}",
                                 body, sizeof body, &e), HEM_OTP_OK);
    assert_non_null(strstr(body, "\"code\":\"123456\""));
    env_close(&e);

    /* --in FILE. */
    {
        char path[300];
        path_in_dir("code.txt", path, sizeof path);
        write_path(path, "123456\n", 7);
        otp_defaults(&o, &e);
        o.counter = "5";
        o.in_path = path;
        assert_int_equal(verify_once(&o, "", 200,
                                     "{\"verified\":true,\"step\":6}",
                                     body, sizeof body, &e), HEM_OTP_OK);
        assert_non_null(strstr(body, "\"code\":\"123456\""));
        env_close(&e);
        remove(path);
    }
}

static void test_verify_results(void **state)
{
    env_t e = { 0 };
    hem_otp_opts o;
    (void)state;

    otp_defaults(&o, &e);
    assert_int_equal(verify_once(&o, "000000\n", 200, "{\"verified\":false}",
                                 NULL, 0, &e), HEM_OTP_VERIFY_EXIT_MISMATCH);
    assert_string_equal(e.out_text, "");
    assert_non_null(strstr(e.err_text, "does not match within the window"));
    assert_null(strstr(e.err_text, "000000"));
    env_close(&e);

    /* A match outside the requested window: the SDK refuses it. */
    otp_defaults(&o, &e);
    o.counter = "5";
    o.window = "1";
    assert_int_equal(verify_once(&o, "123456\n", 200,
                                 "{\"verified\":true,\"step\":9}",
                                 NULL, 0, &e), HEM_OTP_RUNTIME);
    assert_string_equal(e.out_text, "");
    env_close(&e);

    /* The replay guard. */
    otp_defaults(&o, &e);
    o.counter = "5";
    o.last_step = "6";
    assert_int_equal(verify_once(&o, "123456\n", 200,
                                 "{\"verified\":true,\"step\":6}",
                                 NULL, 0, &e), HEM_OTP_VERIFY_EXIT_REPLAY);
    assert_string_equal(e.out_text, "");
    assert_non_null(strstr(e.err_text, "code already used: step 6 is not "
                                       "after the last accepted step 6"));
    env_close(&e);

    otp_defaults(&o, &e);
    o.counter = "5";
    o.window = "2";                  /* step 7 lies inside 5..7 */
    o.last_step = "6";
    assert_int_equal(verify_once(&o, "123456\n", 200,
                                 "{\"verified\":true,\"step\":7}",
                                 NULL, 0, &e), HEM_OTP_OK);
    assert_string_equal(e.out_text, "step: 7\n");
    env_close(&e);

    /* Device statuses as otp code. */
    otp_defaults(&o, &e);
    assert_int_equal(verify_once(&o, "123456\n", 400, NULL, NULL, 0, &e),
                     HEM_OTP_RUNTIME);
    assert_null(strstr(e.err_text, "123456"));
    env_close(&e);
    otp_defaults(&o, &e);
    assert_int_equal(verify_once(&o, "123456\n", 409, NULL, NULL, 0, &e),
                     HEM_TOOL_EXIT_STATE);
    assert_non_null(strstr(e.err_text, "hem-tool checkin"));
    env_close(&e);
}

static void test_verify_refusals(void **state)
{
    static const struct {
        const char *in, *digits, *window, *last;
    } bad[] = {
        { "12345\n", NULL, NULL, NULL },
        { "1234567\n", NULL, NULL, NULL },
        { "12345a\n", NULL, NULL, NULL },
        { "", NULL, NULL, NULL },
        { "\n", NULL, NULL, NULL },
        { " 123456\n", NULL, NULL, NULL },
        { "123456\n", "8", NULL, NULL },
        { "123456\n", NULL, "11", NULL },
        { "123456\n", NULL, "-1", NULL },
        { "123456\n", NULL, NULL, "x" },
        { "123456789012345678901234567890123456789012345\n", NULL, NULL, NULL },
    };
    size_t i;
    char path[300];
    env_t e = { 0 };
    hem_otp_opts o;
    (void)state;

    for (i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        otp_defaults(&o, &e);
        o.digits = bad[i].digits;
        o.window = bad[i].window;
        o.last_step = bad[i].last;
        o.check_firmware = true;
        assert_int_equal(verify_once(&o, bad[i].in, 0, NULL, NULL, 0, &e),
                         HEM_OTP_USAGE);
        assert_int_equal((int)requests(&e), 0);
        assert_string_equal(e.out_text, "");
        if (bad[i].in[0] != '\0' && bad[i].in[0] != '\n') {
            char code[64];
            snprintf(code, sizeof code, "%s", bad[i].in);
            code[strcspn(code, "\n")] = '\0';
            assert_null(strstr(e.err_text, code));
        }
        env_close(&e);
    }

    /* --in of a missing file. */
    path_in_dir("missing-code.txt", path, sizeof path);
    remove(path);
    otp_defaults(&o, &e);
    o.in_path = path;
    assert_int_equal(verify_once(&o, "123456\n", 0, NULL, NULL, 0, &e),
                     HEM_OTP_USAGE);
    assert_int_equal((int)requests(&e), 0);
    env_close(&e);
}

/* --- otp derive ---------------------------------------------------------- */

static void derive_defaults(hem_otp_derive_opts *o, env_t *e)
{
    memset(o, 0, sizeof *o);
    o->passphrase = EJWT_FX_PASSPHRASE;
    o->kid = KID;
    o->label = "L";
    o->out = e->out;
    o->err = e->err;
}

static int derive_once(hem_otp_derive_opts *o, long status, const char *reply,
                       char *body, size_t cap, env_t *e)
{
    int ret;
    env_open(e);
    o->out = e->out;
    o->err = e->err;
    if (status != 0) {
        push_login(e);
        push(e, status, reply);
    }
    ret = hem_otp_derive_run(e->ctx, o);
    env_capture(e);
    if (body != NULL) {
        assert_true(requests(e) >= 3);
        snprintf(body, cap, "%s", body_of(e, 2, DERIVE_PATH));
    }
    return ret;
}

static void test_derive_bodies(void **state)
{
    env_t e = { 0 };
    hem_otp_derive_opts o;
    char body[512], claim[128], path[300];
    uint8_t pub[32];
    size_t i;
    (void)state;

    for (i = 0; i < sizeof pub; i++) {
        pub[i] = (uint8_t)i;
    }
    path_in_dir("peer.pub", path, sizeof path);
    write_path(path, pub, sizeof pub);

    /* The peer's raw public key + a salt. */
    derive_defaults(&o, &e);
    o.peer_pub = path;
    o.salt = "hex:000102";
    assert_int_equal(derive_once(&o, 200, "{\"kid\":\"" NEW_KID "\"}", body,
                                 sizeof body, &e), HEM_OTP_OK);
    assert_string_equal(body, "{\"kid\":\"" KID "\",\"label\":\"L\","
                              "\"type\":\"SHA1\",\"pubkey\":\"" B64_32 "\","
                              "\"hkdf_salt\":\"AAEC\"}");
    assert_string_equal(e.out_text, NEW_KID "\n");
    assert_non_null(strstr(e.err_text, "encedo-derive:v1:sha1"));
    assert_int_equal((int)count_token_posts(e.fake), 1);
    scope_claim_of(e.fake, 1, claim, sizeof claim);
    assert_string_equal(claim, "\"keymgmt:gen\"");
    env_close(&e);

    /* A stored peer key. */
    derive_defaults(&o, &e);
    o.peer_kid = KID2;
    assert_int_equal(derive_once(&o, 200, "{\"kid\":\"" NEW_KID "\"}", body,
                                 sizeof body, &e), HEM_OTP_OK);
    assert_string_equal(body, "{\"kid\":\"" KID "\",\"label\":\"L\","
                              "\"type\":\"SHA1\",\"ext_kid\":\"" KID2 "\"}");
    env_close(&e);

    /* The HMAC parent (no peer), a descr; the 1.3.x reply carries the
     * record next to the kid - still the KID alone on stdout. */
    derive_defaults(&o, &e);
    o.descr = "acct";
    assert_int_equal(derive_once(&o, 200,
                                 "{\"kid\":\"" NEW_KID "\",\"label\":\"L\","
                                 "\"type\":\"SHA1\",\"created\":1790000000}",
                                 body, sizeof body, &e), HEM_OTP_OK);
    assert_string_equal(body, "{\"kid\":\"" KID "\",\"label\":\"L\","
                              "\"type\":\"SHA1\",\"descr\":\"YWNjdA==\"}");
    assert_null(strstr(body, "mode"));
    assert_null(strstr(body, "return_pubkey"));
    assert_string_equal(e.out_text, NEW_KID "\n");
    assert_non_null(strstr(e.err_text, "HMAC parent"));
    env_close(&e);

    /* --mobile: one push for keymgmt:gen. */
    env_open_url(&e, 1, "https://hem.local");
    derive_defaults(&o, &e);
    o.passphrase = NULL;
    o.mobile = true;
    push_mobile_acquisition(&e);
    push(&e, 200, "{\"kid\":\"" NEW_KID "\"}");
    assert_int_equal(hem_otp_derive_run(e.ctx, &o), HEM_OTP_OK);
    assert_one_push_for(&e, "keymgmt:gen");
    env_close(&e);
    remove(path);
}

static void test_derive_refusals(void **state)
{
    env_t e = { 0 };
    hem_otp_derive_opts o;
    char p32[300], p0[300], p68[300], p129[300];
    uint8_t buf[129];
    char salt129[16];
    int k;
    (void)state;

    memset(buf, 7, sizeof buf);
    write_path(path_in_dir("p32", p32, sizeof p32), buf, 32);
    write_path(path_in_dir("p0", p0, sizeof p0), buf, 0);
    write_path(path_in_dir("p68", p68, sizeof p68), buf, 68);
    write_path(path_in_dir("s129", p129, sizeof p129), buf, 129);
    snprintf(salt129, sizeof salt129, "file:");

    for (k = 0; k < 10; k++) {
        char filesalt[320];
        derive_defaults(&o, &e);
        switch (k) {
        case 0: o.peer_pub = p32; o.peer_kid = KID2; break;
        case 1: o.label = NULL; break;
        case 2: o.label = "0123456789012345678901234567890123456789"
                          "0123456789012345678901234"; break;   /* 65 */
        case 3: o.peer_pub = p0; break;
        case 4: o.peer_pub = p68; break;
        case 5: snprintf(filesalt, sizeof filesalt, "%s%s", salt129, p129);
                o.salt = filesalt; break;
        case 6: o.descr = "EXTAIDx"; break;
        case 7: o.kid = "09bd0958e1499ecfd51ea62a3f49a84"; break;
        case 8: o.salt = "hex:"; break;
        default: o.peer_kid = "nothex"; break;
        }
        env_open(&e);
        o.out = e.out;
        o.err = e.err;
        o.check_firmware = true;
        assert_int_equal(hem_otp_derive_run(e.ctx, &o), HEM_OTP_USAGE);
        assert_int_equal((int)requests(&e), 0);
        env_close(&e);
    }
    remove(p32);
    remove(p0);
    remove(p68);
    remove(p129);

    /* 128 bytes of salt are sent. */
    {
        char p128[300], fs[320], body[1024];
        write_path(path_in_dir("s128", p128, sizeof p128), buf, 128);
        snprintf(fs, sizeof fs, "file:%s", p128);
        derive_defaults(&o, &e);
        o.salt = fs;
        assert_int_equal(derive_once(&o, 200, "{\"kid\":\"" NEW_KID "\"}",
                                     body, sizeof body, &e), HEM_OTP_OK);
        assert_non_null(strstr(body, "\"hkdf_salt\":"));
        env_close(&e);
        remove(p128);
    }
}

static void test_derive_statuses(void **state)
{
    env_t e = { 0 };
    hem_otp_derive_opts o;
    (void)state;

    derive_defaults(&o, &e);
    assert_int_equal(derive_once(&o, 406, NULL, NULL, 0, &e), HEM_OTP_RUNTIME);
    assert_non_null(strstr(e.err_text, "the parent cannot derive"));
    env_close(&e);

    derive_defaults(&o, &e);
    assert_int_equal(derive_once(&o, 409, NULL, NULL, 0, &e),
                     HEM_TOOL_EXIT_STATE);
    assert_non_null(strstr(e.err_text, "the seed already exists"));
    env_close(&e);

    derive_defaults(&o, &e);
    assert_int_equal(derive_once(&o, 400, NULL, NULL, 0, &e), HEM_OTP_RUNTIME);
    assert_non_null(strstr(e.err_text, "rejected"));
    env_close(&e);

    derive_defaults(&o, &e);
    assert_int_equal(derive_once(&o, 500, NULL, NULL, 0, &e), HEM_OTP_RUNTIME);
    assert_non_null(strstr(e.err_text, "IS stored"));
    env_close(&e);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_code_bodies),
        cmocka_unit_test(test_code_refusals),
        cmocka_unit_test(test_code_statuses),
        cmocka_unit_test(test_code_mobile_http_firmware),
        cmocka_unit_test(test_verify_bodies),
        cmocka_unit_test(test_verify_results),
        cmocka_unit_test(test_verify_refusals),
        cmocka_unit_test(test_derive_bodies),
        cmocka_unit_test(test_derive_refusals),
        cmocka_unit_test(test_derive_statuses),
    };
    const char *tmp = getenv("TMPDIR");
    snprintf(g_dir, sizeof g_dir, "%s", (tmp != NULL && tmp[0] != '\0')
                                            ? tmp : ".");
    return cmocka_run_group_tests(tests, NULL, NULL);
}
