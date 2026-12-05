/*
 * test_init_tool.c — hem-tool `init-device` orchestration, driven offline
 * through the fake transport.
 *
 * verifies: REQ-TOOL-021 (check-in → GET init → POST init sequence with the
 *           Manager-default cfg and the master key derived from the given
 *           24 words; defaults vs explicit cfg flags; exactly one master
 *           source, missing required flags and an invalid mnemonic → exit 2
 *           with zero traffic; firmware 1.3.x verdicts: 409 + a status
 *           without `inited` → 3 "already initialised", 409 + inited:false
 *           [busy / self-test failure] → 1, 406 [the configuration write
 *           failed; 1.2.2's "already"] → 1 and never 3, 403 → 4, 400 → 5;
 *           after the init the post-init disk format is waited out [status
 *           `format` until "done"] before the reboot - never finishing →
 *           1 with --reboot and no reboot sent, a warning and 0 without;
 *           --master-generate prints 24 words once; rev 5: the CSR [base64
 *           DER] written as PEM folded at 64 columns to --csr-out or stdout;
 *           the local limits [user / email 63, hostname 55, origin 127, the
 *           six storage modes, a positive disk0, the policy names] → 2
 *           with zero requests; EHEM_MASTER_SECRET_HEX / --master-file [24
 *           words or 64 hex] give the same master key as the words / hex;
 *           a 500 on the commit → 1 "check hem-tool status"; the next step
 *           names tls-recover), REQ-TOOL-034 (--policy: the names in the
 *           cfg in bit order, "policy: ..." printed, the raw_ecdh_enabled
 *           warning; none = no member; parse / format round trip);
 *           REQ-TOOL-021 rev 7 (no --disk0-size: one status read before
 *           the check-in and Encedo Manager's default - a quarter of the
 *           card in whole GiB, hem-tool's fallback 8388608 when the card
 *           size is unknown or under 2 GiB - sent
 *           and named in the progress line; the pure rule; a given size as
 *           given, no status read), REQ-TOOL-067
 *           (init-device asks twice on the terminal hook: a mismatch -> 2
 *           with zero requests, equal answers -> that passphrase's user key;
 *           a usage error asks nothing),
 *           --reboot reboots and waits
 *           seen-down-then-back, or back with a LOWER uptime [the virtual
 *           HEM, no down gap])
 *
 * ATTENDED-ONLY live verification (REQ-TEST-007): this file is the whole
 * automated coverage; the real init happens at the M10 gate.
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
#include "proto_auth.h"
#include "ejwt.h"
#include "json.h"
#include "crypto_shim.h"
#include "transport.h"
#include "fake_transport.h"
#include "tool_auth.h"
#include "fixtures/ejwt_login_vector.h"

#define INIT_CHALLENGE_JSON \
    "{\"exp\":2000000000,\"spk\":\"" EJWT_FX_SPK "\",\"jti\":\"" EJWT_FX_JTI "\"," \
    "\"genuine\":\"GEN\",\"eid\":\"" EJWT_FX_EID "\"}"

static const char CI_CHALLENGE[] = "{\"check\":\"BLOB\"}";
static const char CI_VERIFIED[]  = "{\"checked\":\"CLOUD\"}";
static const char CI_OK[]        = "{\"status\":\"OK\"}";
/* Firmware 1.3.x status replies (SDK test_init.c): right after the init
 * (initialised - no `inited` - and formatting), the format done, an
 * uninitialised device busy formatting / in a self-test failure state, and
 * the rebooted device (a lower uptime). */
static const char STATUS_FMT[] =
    "{\"ctx\":0,\"uptime\":100,\"temp\":31,\"fls_state\":0,\"cc_mode\":0,"
    "\"format\":\"status3\"}";
static const char STATUS_DONE[] =
    "{\"ctx\":0,\"uptime\":101,\"temp\":31,\"fls_state\":0,\"cc_mode\":0,"
    "\"format\":\"done\"}";
static const char STATUS_BUSY[] =
    "{\"inited\":false,\"ctx\":0,\"uptime\":100,\"temp\":31,\"fls_state\":0,"
    "\"cc_mode\":0,\"format\":\"status3\"}";
static const char STATUS_FLS[] =
    "{\"inited\":false,\"ctx\":0,\"uptime\":100,\"temp\":31,\"fls_state\":4,"
    "\"cc_mode\":0}";
static const char STATUS_OK[]    =
    "{\"ctx\":0,\"uptime\":3,\"temp\":35,\"fls_state\":0,\"cc_mode\":0,"
    "\"https\":false}";
/* The status read before the init (no --disk0-size): an uninitialised
 * device without storage entries (an EPA), and a PPA whose card holds
 * 64 GiB - one entry, the number its LAST sector. */
static const char STATUS_NOCARD[] =
    "{\"inited\":false,\"ctx\":0,\"uptime\":40,\"temp\":31,"
    "\"fls_state\":0,\"cc_mode\":0}";
static const char STATUS_CARD64[] =
    "{\"inited\":false,\"ctx\":0,\"uptime\":40,\"temp\":31,"
    "\"fls_state\":0,\"cc_mode\":0,\"storage\":[\"134217727:-\"]}";

/* REQ-AUTH-012 vector 1 (the Manager-code fixture, test_bip39.c). */
static const char WORDS[] =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon "
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon "
    "abandon abandon abandon abandon abandon art";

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
    assert_int_equal(ehem_ctx_create("http://hem.local", &opts, &ctx), EHEM_OK);
    return ctx;
}

static void push(ehem_transport *fake, int status, const char *body)
{
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, status, body), 0);
}

static void push_checkin(ehem_transport *fake)
{
    push(fake, 200, CI_CHALLENGE);
    push(fake, 200, CI_VERIFIED);
    push(fake, 200, CI_OK);
}

/* A run without --disk0-size: the status read of the disk0 default (a
 * status without storage entries - an EPA: the 4 GiB fallback), then the check-in legs (requests 0..3). */
static void push_start(ehem_transport *fake)
{
    push(fake, 200, STATUS_NOCARD);
    push_checkin(fake);
}

static void make_reply(char *out, size_t cap, const char *extra)
{
    char payload[96], seg[160];
    int m = snprintf(payload, sizeof payload, "{\"exp\":%lld,\"k\":\"init\"}",
                     (long long)(EJWT_FX_NOW + 100000));
    size_t n = ehem_b64url_encode((const uint8_t *)payload, (size_t)m, seg, sizeof seg);
    assert_int_not_equal(n, (size_t)-1);
    snprintf(out, cap, "{\"instanceid\":\"uuid-tool-1\",\"token\":\"hdr.%s.sig\"%s}",
             seg, extra);
}

static char *slurp(FILE *f)
{
    long n;
    char *buf;
    assert_int_equal(fseek(f, 0, SEEK_END), 0);
    n = ftell(f);
    rewind(f);
    buf = malloc((size_t)n + 1);
    assert_non_null(buf);
    assert_int_equal(fread(buf, 1, (size_t)n, f), (size_t)n);
    buf[n] = '\0';
    return buf;
}

static void base_opts(hem_init_opts *o, FILE *out)
{
    memset(o, 0, sizeof *o);
    o->passphrase = EJWT_FX_PASSPHRASE;
    o->master_words = WORDS;
    o->user = "alice";
    o->email = "alice@example.com";
    o->hostname = "my.ence.do";
    o->out = out;
    o->err = out;
    o->poll_attempts = 4;
    o->poll_delay_ms = 0;
}

/* The cfg object of the init JWT the tool posted (request index `idx`). */
static ehem_json *posted_cfg(ehem_transport *fake, size_t idx, ehem_json **root_out)
{
    const fake_captured_request *post = fake_transport_request(fake, idx);
    assert_int_equal(post->method, EHEM_HTTP_POST);
    assert_string_equal(post->path, "/api/auth/init");
    ehem_json *body = ehem_json_parse((const char *)post->body, post->body_len);
    assert_non_null(body);
    const char *jwt = NULL;
    assert_true(ehem_json_get_string(body, "init", &jwt));
    const char *d1 = strchr(jwt, '.');
    const char *d2 = strchr(d1 + 1, '.');
    static uint8_t plbuf[4096];
    size_t pn = ehem_b64url_decode(d1 + 1, (size_t)(d2 - d1 - 1), plbuf, sizeof plbuf);
    assert_int_not_equal(pn, (size_t)-1);
    ehem_json *claims = ehem_json_parse((const char *)plbuf, pn);
    assert_non_null(claims);
    ehem_json_free(body);
    *root_out = claims;
    return (ehem_json *)ehem_json_get(claims, "cfg");
}

/* The decoded claims text of the init JWT (request `idx`), NUL-terminated. */
static const char *posted_claims_text(ehem_transport *fake, size_t idx)
{
    static char text[4096];
    const fake_captured_request *post = fake_transport_request(fake, idx);
    const char *b = (const char *)post->body;
    const char *d1 = strchr(b, '.');
    const char *d2 = strchr(d1 + 1, '.');
    size_t pn = ehem_b64url_decode(d1 + 1, (size_t)(d2 - d1 - 1),
                                   (uint8_t *)text, sizeof text - 1);
    assert_int_not_equal(pn, (size_t)-1);
    text[pn] = '\0';
    return text;
}

/* Full sequence with the Manager defaults; the master key in the JWT is the
 * one the 24 words derive to. */
static void test_full_defaults(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);
    char reply[512];
    make_reply(reply, sizeof reply, ",\"reboot_required\":true,\"genuine\":\"G2\"");

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_start(fake);                          /* req 0: status, 1..3 */
    push(fake, 200, INIT_CHALLENGE_JSON);      /* req 4 */
    push(fake, 200, reply);                    /* req 5 */
    push(fake, 200, STATUS_DONE);              /* req 6: the format check */
    ehem_ctx *ctx = ctx_with(fake);
    FILE *out = tmpfile();
    hem_init_opts o;
    base_opts(&o, out);

    assert_int_equal(hem_init_device_run(ctx, &o), HEM_INIT_OK);
    assert_int_equal((int)fake_transport_request_count(fake), 7);
    assert_string_equal(fake_transport_request(fake, 0)->path, "/api/system/status");
    assert_string_equal(fake_transport_request(fake, 1)->path, "/api/system/checkin");
    assert_string_equal(fake_transport_request(fake, 4)->path, "/api/auth/init");
    assert_string_equal(fake_transport_request(fake, 6)->path, "/api/system/status");

    ehem_json *claims = NULL;
    ehem_json *cfg = posted_cfg(fake, 5, &claims);
    assert_non_null(cfg);
    const char *s = NULL; int64_t n64 = 0; bool b = false;
    uint8_t secret[32], priv[32], pub[32];
    char pub_b64[64];
    assert_int_equal(ehem_master_secret_from_mnemonic(NULL, WORDS, secret), EHEM_OK);
    assert_int_equal(ehem_x25519_keypair_from_seed(secret, priv, pub), EHEM_OK);
    assert_int_not_equal(ehem_b64_std_encode(pub, 32, pub_b64, sizeof pub_b64), (size_t)-1);
    assert_true(ehem_json_get_string(cfg, "masterkey", &s)); assert_string_equal(s, pub_b64);
    assert_true(ehem_json_get_string(claims, "iss", &s));    assert_string_equal(s, pub_b64);
    assert_true(ehem_json_get_string(cfg, "user", &s));      assert_string_equal(s, "alice");
    assert_true(ehem_json_get_string(cfg, "hostname", &s));  assert_string_equal(s, "my.ence.do");
    assert_true(ehem_json_get_string(cfg, "ip", &s));        assert_string_equal(s, HEM_INIT_DEFAULT_IP);
    assert_true(ehem_json_get_int64(cfg, "storage_mode", &n64));      assert_true(n64 == HEM_INIT_DEFAULT_STORAGE_MODE);
    assert_true(ehem_json_get_int64(cfg, "storage_disk0size", &n64)); assert_true(n64 == HEM_INIT_DEFAULT_DISK0_SIZE);
    assert_true(ehem_json_get_string(cfg, "origin", &s));    assert_string_equal(s, "*");
    assert_true(ehem_json_get_bool(cfg, "trusted_ts", &b));  assert_true(b);
    assert_true(ehem_json_get_bool(cfg, "dnsd", &b));        assert_false(b);
    assert_true(ehem_json_get_bool(cfg, "gen_csr", &b));     assert_false(b);
    ehem_json_free(claims);

    char *text = slurp(out);
    assert_non_null(strstr(text, "instanceid=uuid-tool-1"));
    assert_non_null(strstr(text, "reboot_required=yes"));
    assert_non_null(strstr(text, "hem-tool reboot (required)"));
    assert_non_null(strstr(text, "policy: none\n"));
    /* verifies: REQ-TOOL-021 rev 7 - no --disk0-size and a status without
     * storage entries: hem-tool's fallback, 8388608, sent and named. */
    assert_non_null(strstr(text, "disk0 8388608 sectors (4 GiB, hem-tool's "
                                 "fallback: card size unknown or under "
                                 "2 GiB), policy none)"));
    /* verifies: REQ-TOOL-021 rev 5 - the next step names tls-recover */
    assert_non_null(strstr(text, "tls-recover"));
    assert_null(strstr(text, "MASTER MNEMONIC"));            /* given words are never echoed */
    assert_null(strstr(posted_claims_text(fake, 5), "policy"));
    free(text);
    fclose(out);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* Explicit cfg flags reach the JWT; --csr-out writes the PEM. */
static void test_flags_and_csr_out(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);
    char reply[512];
    /* SDK 2.0 / firmware 1.3.x: the CSR is base64 DER with no PEM armour;
     * hem-tool writes it as PEM. */
    make_reply(reply, sizeof reply, ",\"csr\":\"MIIBCTCBsAIBADAVMRMwEQYDVQQD\"");
    const char *path = "hem_init_csr_test.pem";   /* in the test's CWD */

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_checkin(fake);
    push(fake, 200, INIT_CHALLENGE_JSON);
    push(fake, 200, reply);
    push(fake, 200, STATUS_DONE);
    ehem_ctx *ctx = ctx_with(fake);
    FILE *out = tmpfile();
    hem_init_opts o;
    base_opts(&o, out);
    o.ip = "10.0.0.9/16";
    o.storage_mode = 83;
    o.disk0_size = 4194304;
    o.origin = "https://app";
    o.dnsd = 1;
    o.no_trusted_backend = 1;
    o.gen_csr = 1;
    o.ctx_id = 5;
    o.csr_out = path;
    o.policy_list = "pubkey_in_list,raw_ecdh_enabled";

    assert_int_equal(hem_init_device_run(ctx, &o), HEM_INIT_OK);
    /* verifies: REQ-TOOL-034 - the names in bit order in cfg.policy */
    assert_non_null(strstr(posted_claims_text(fake, 4),
                           "\"policy\":[\"raw_ecdh_enabled\",\"pubkey_in_list\"]"));
    ehem_json *claims = NULL;
    ehem_json *cfg = posted_cfg(fake, 4, &claims);
    const char *s = NULL; int64_t n64 = 0; bool b = false;
    assert_true(ehem_json_get_string(cfg, "ip", &s));        assert_string_equal(s, "10.0.0.9/16");
    assert_true(ehem_json_get_int64(cfg, "storage_mode", &n64));      assert_true(n64 == 83);
    assert_true(ehem_json_get_int64(cfg, "storage_disk0size", &n64)); assert_true(n64 == 4194304);
    {
        /* verifies: REQ-TOOL-021 rev 7 - a given size is sent as given,
         * without the default note and without the status read (request 0
         * is the check-in). */
        char *t = slurp(out);
        assert_non_null(strstr(t, "disk0 4194304 sectors, policy"));
        assert_null(strstr(t, "Encedo Manager's default"));
        assert_string_equal(fake_transport_request(fake, 0)->path,
                            "/api/system/checkin");
        free(t);
    }
    assert_true(ehem_json_get_string(cfg, "origin", &s));    assert_string_equal(s, "https://app");
    assert_true(ehem_json_get_bool(cfg, "dnsd", &b));        assert_true(b);
    assert_true(ehem_json_get_bool(cfg, "trusted_backend", &b)); assert_false(b);
    assert_true(ehem_json_get_bool(cfg, "gen_csr", &b));     assert_true(b);
    assert_true(ehem_json_get_int64(cfg, "ctx", &n64));      assert_true(n64 == 5);
    ehem_json_free(claims);

    FILE *f = fopen(path, "rb");
    assert_non_null(f);
    char *pem = slurp(f);
    fclose(f);
    remove(path);
    assert_string_equal(pem, "-----BEGIN CERTIFICATE REQUEST-----\n"
                             "MIIBCTCBsAIBADAVMRMwEQYDVQQD\n"
                             "-----END CERTIFICATE REQUEST-----\n");
    free(pem);
    char *text = slurp(out);
    assert_non_null(strstr(text, "csr: written to"));
    assert_non_null(strstr(text, "policy: raw_ecdh_enabled,pubkey_in_list\n"));
    assert_non_null(strstr(text, "warning: raw_ecdh_enabled is set"));
    free(text);
    fclose(out);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* Usage errors: zero traffic. */
static void test_usage_errors(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);
    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    ehem_ctx *ctx = ctx_with(fake);
    FILE *out = tmpfile();
    hem_init_opts o;

    base_opts(&o, out); o.passphrase = NULL;
    assert_int_equal(hem_init_device_run(ctx, &o), HEM_INIT_USAGE);
    base_opts(&o, out); o.master_words = NULL;            /* no source */
    assert_int_equal(hem_init_device_run(ctx, &o), HEM_INIT_USAGE);
    base_opts(&o, out); o.master_generate = 1;            /* two sources */
    assert_int_equal(hem_init_device_run(ctx, &o), HEM_INIT_USAGE);
    base_opts(&o, out); o.hostname = NULL;
    assert_int_equal(hem_init_device_run(ctx, &o), HEM_INIT_USAGE);
    base_opts(&o, out); o.master_words = "abandon abandon art";
    assert_int_equal(hem_init_device_run(ctx, &o), HEM_INIT_USAGE);
    base_opts(&o, out); o.master_words = NULL; o.master_hex = "zz";
    assert_int_equal(hem_init_device_run(ctx, &o), HEM_INIT_USAGE);
    /* verifies: REQ-TOOL-021 rev 5 - the firmware 1.3.x limits */
    base_opts(&o, out);
    o.user = "uuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuu"; /* 64 */
    assert_int_equal(hem_init_device_run(ctx, &o), HEM_INIT_USAGE);
    base_opts(&o, out);
    o.email = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"; /* 64 */
    assert_int_equal(hem_init_device_run(ctx, &o), HEM_INIT_USAGE);
    base_opts(&o, out);
    o.hostname = "hhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhh"; /* 56 */
    assert_int_equal(hem_init_device_run(ctx, &o), HEM_INIT_USAGE);
    base_opts(&o, out);
    o.hostname = "hhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhh"; /* 55: ok... */
    o.storage_mode = 82;                                  /* ...but mode 82 */
    o.storage_mode_set = true;
    assert_int_equal(hem_init_device_run(ctx, &o), HEM_INIT_USAGE);
    base_opts(&o, out);
    {
        char origin[129];
        memset(origin, 'o', 128);
        origin[128] = '\0';
        o.origin = origin;
        assert_int_equal(hem_init_device_run(ctx, &o), HEM_INIT_USAGE);
    }
    base_opts(&o, out); o.disk0_size = 0; o.disk0_set = true;
    assert_int_equal(hem_init_device_run(ctx, &o), HEM_INIT_USAGE);
    base_opts(&o, out); o.policy_list = "foo";
    assert_int_equal(hem_init_device_run(ctx, &o), HEM_INIT_USAGE);
    base_opts(&o, out); o.master_file = "no/such/master.txt"; o.master_words = NULL;
    assert_int_equal(hem_init_device_run(ctx, &o), HEM_INIT_USAGE);
    base_opts(&o, out); o.master_file = "x.txt";          /* two sources */
    assert_int_equal(hem_init_device_run(ctx, &o), HEM_INIT_USAGE);
    assert_int_equal((int)fake_transport_request_count(fake), 0);

    char *text = slurp(out);
    assert_non_null(strstr(text, "24-word BIP39"));
    assert_non_null(strstr(text, "64 hex"));
    assert_non_null(strstr(text, "--hostname 55"));
    assert_non_null(strstr(text, "80, 81, 83, 160, 161, 163"));
    assert_non_null(strstr(text, "512-byte sectors"));
    assert_non_null(strstr(text, "raw_ecdh_enabled, pubkey_in_search"));
    assert_non_null(strstr(text, "cannot read --master-file"));
    assert_null(strstr(text, "abandon"));                 /* no secret echoed */
    free(text);
    fclose(out);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* Device verdicts after the check-in (firmware 1.3.x). A 409 on either
 * init leg makes the SDK probe status once, then the tool probes it itself:
 * no `inited` (initialised, formatting or not) → 3; inited:false (busy
 * formatting, a self-test failure) or a failing status read → 16. A 406
 * (the configuration write failed; 1.2.2 meant "already") → 1, never 3.
 * 403 → 4, 400 → 5, 401 → 1.
 * verifies: REQ-TOOL-032 (the init exception: 3 only when the status shows
 * the device initialised, every other 409 → 16), REQ-TOOL-037 (the
 * device's 400 keeps the command's own code 5) */
static void test_device_exits(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);
    const struct {
        int get_status; int post_status; const char *probe; int exit;
        const char *says;
    } cases[] = {
        { 409, 0,   STATUS_DONE, HEM_INIT_ALREADY, "already initialised" },
        { 200, 409, STATUS_FMT,  HEM_INIT_ALREADY, "already initialised" },
        { 409, 0,   STATUS_BUSY, HEM_TOOL_EXIT_STATE, "busy" },
        { 409, 0,   STATUS_FLS,  HEM_TOOL_EXIT_STATE, "self-test failure" },
        { 409, 0,   NULL,        HEM_TOOL_EXIT_STATE, "hem-tool status" },
        { 200, 406, NULL,        HEM_INIT_RUNTIME, "stays uninitialised" },
        { 200, 500, NULL,        HEM_INIT_RUNTIME, "check hem-tool status" },
        { 406, 0,   NULL,        HEM_INIT_RUNTIME, NULL },
        { 403, 0,   NULL,        HEM_INIT_RTC,     NULL },
        { 200, 400, NULL,        HEM_INIT_CFG,     NULL },
        { 200, 401, NULL,        HEM_INIT_RUNTIME, NULL },
    };
    for (size_t k = 0; k < sizeof cases / sizeof cases[0]; k++) {
        ehem_transport *fake = fake_transport_new();
        assert_non_null(fake);
        push_start(fake);
        if (cases[k].get_status == 200) {
            push(fake, 200, INIT_CHALLENGE_JSON);
            push(fake, cases[k].post_status, NULL);
        } else {
            push(fake, cases[k].get_status, NULL);
        }
        if (cases[k].probe != NULL) {
            push(fake, 200, cases[k].probe);   /* the SDK's probe */
            push(fake, 200, cases[k].probe);   /* the tool's probe */
        }
        ehem_ctx *ctx = ctx_with(fake);
        FILE *out = tmpfile();
        hem_init_opts o;
        base_opts(&o, out);
        o.master_words = NULL;
        o.master_hex = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";
        assert_int_equal(hem_init_device_run(ctx, &o), cases[k].exit);
        char *text = slurp(out);
        if (cases[k].says != NULL) {
            assert_non_null(strstr(text, cases[k].says));
        }
        if (cases[k].exit != HEM_INIT_ALREADY) {
            assert_null(strstr(text, "the device is already initialised"));
        }
        if (cases[k].probe != NULL) {
            /* both probes consumed, nothing more */
            size_t n = fake_transport_request_count(fake);
            assert_string_equal(fake_transport_request(fake, n - 1)->path,
                                "/api/system/status");
            assert_string_equal(fake_transport_request(fake, n - 2)->path,
                                "/api/system/status");
        }
        free(text);
        fclose(out);
        ehem_ctx_destroy(ctx);
        fake_transport_free(fake);
    }
}

/* One successful init with `o` (after base_opts adjustments); returns the
 * masterkey claim (static) and the captured out text (malloc'd). */
static const char *init_masterkey(hem_init_opts *o, char **text_out)
{
    static char mk[64];
    char reply[512];
    const char *s = NULL;
    ehem_json *claims = NULL;
    ehem_transport *fake = fake_transport_new();
    ehem_ctx *ctx;
    FILE *out = o->out;

    make_reply(reply, sizeof reply, "");
    assert_non_null(fake);
    push_start(fake);
    push(fake, 200, INIT_CHALLENGE_JSON);
    push(fake, 200, reply);
    push(fake, 200, STATUS_DONE);
    ctx = ctx_with(fake);
    assert_int_equal(hem_init_device_run(ctx, o), HEM_INIT_OK);
    ehem_json *cfg = posted_cfg(fake, 5, &claims);
    assert_true(ehem_json_get_string(cfg, "masterkey", &s));
    snprintf(mk, sizeof mk, "%s", s);
    ehem_json_free(claims);
    *text_out = slurp(out);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
    return mk;
}

static void write_file(const char *path, const char *content)
{
    FILE *f = fopen(path, "wb");
    assert_non_null(f);
    fputs(content, f);
    fclose(f);
}

/* The master sources (REQ-TOOL-021 rev 5): --master-file with the 24 words
 * (trailing newline) gives the words' master key; --master-file with 64 hex
 * digits and the hex source (EHEM_MASTER_SECRET_HEX, main.c's mapping) give
 * the same key as each other; the secret is never printed. A file of 23
 * words → 2. */
static void test_master_sources(void **state)
{
#define HEX "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
    const char *words_path = "hem_init_master_words.txt";
    const char *hex_path = "hem_init_master_hex.txt";
    char mk_words[64], mk_file[64], mk_hex[64], mk_hexfile[64];
    char *text;
    hem_init_opts o;
    (void)state;
    set_now(EJWT_FX_NOW);

    base_opts(&o, tmpfile());
    snprintf(mk_words, sizeof mk_words, "%s", init_masterkey(&o, &text));
    free(text);
    fclose(o.out);

    write_file(words_path, "  abandon abandon abandon abandon abandon abandon "
               "abandon abandon abandon abandon abandon abandon abandon "
               "abandon abandon abandon abandon abandon abandon abandon "
               "abandon abandon abandon art\n");
    base_opts(&o, tmpfile());
    o.master_words = NULL;
    o.master_file = words_path;
    snprintf(mk_file, sizeof mk_file, "%s", init_masterkey(&o, &text));
    assert_null(strstr(text, "abandon"));
    free(text);
    fclose(o.out);
    assert_string_equal(mk_file, mk_words);

    base_opts(&o, tmpfile());
    o.master_words = NULL;
    o.master_hex = HEX;
    snprintf(mk_hex, sizeof mk_hex, "%s", init_masterkey(&o, &text));
    assert_null(strstr(text, HEX));
    free(text);
    fclose(o.out);

    write_file(hex_path, HEX "\r\n");
    base_opts(&o, tmpfile());
    o.master_words = NULL;
    o.master_file = hex_path;
    snprintf(mk_hexfile, sizeof mk_hexfile, "%s", init_masterkey(&o, &text));
    assert_null(strstr(text, "0102030405"));
    free(text);
    fclose(o.out);
    assert_string_equal(mk_hexfile, mk_hex);
    assert_string_not_equal(mk_hex, mk_words);

    /* 23 words / 63 hex digits → 2, nothing sent. */
    {
        ehem_transport *fake = fake_transport_new();
        ehem_ctx *ctx = ctx_with(fake);
        write_file(words_path, "abandon abandon abandon abandon abandon "
                   "abandon abandon abandon abandon abandon abandon abandon "
                   "abandon abandon abandon abandon abandon abandon abandon "
                   "abandon abandon abandon art\n");
        base_opts(&o, tmpfile());
        o.master_words = NULL;
        o.master_file = words_path;
        assert_int_equal(hem_init_device_run(ctx, &o), HEM_INIT_USAGE);
        fclose(o.out);
        write_file(hex_path, "0102030405060708090a0b0c0d0e0f101112131415161718"
                   "191a1b1c1d1e1f2\n");
        base_opts(&o, tmpfile());
        o.master_words = NULL;
        o.master_file = hex_path;
        assert_int_equal(hem_init_device_run(ctx, &o), HEM_INIT_USAGE);
        fclose(o.out);
        assert_int_equal((int)fake_transport_request_count(fake), 0);
        ehem_ctx_destroy(ctx);
        fake_transport_free(fake);
    }
    remove(words_path);
    remove(hex_path);
#undef HEX
}

/* A CSR longer than 64 base64 characters printed on stdout is folded at 64
 * columns; the folded body is the device's base64, unchanged. */
static void test_csr_pem_on_stdout(void **state)
{
    static const char CSR[] =
        "MIIBCTCBsAIBADAVMRMwEQYDVQQDDApteS5lbmNlLmRvMCowBQYDK2VwAyEAAQIDBAUG"
        "BwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=";
    char reply[512], extra[256];
    hem_init_opts o;
    char *text;
    (void)state;
    set_now(EJWT_FX_NOW);

    snprintf(extra, sizeof extra, ",\"csr\":\"%s\"", CSR);
    make_reply(reply, sizeof reply, extra);
    ehem_transport *fake = fake_transport_new();
    push_start(fake);
    push(fake, 200, INIT_CHALLENGE_JSON);
    push(fake, 200, reply);
    push(fake, 200, STATUS_DONE);
    ehem_ctx *ctx = ctx_with(fake);
    base_opts(&o, tmpfile());
    o.gen_csr = 1;
    assert_int_equal(hem_init_device_run(ctx, &o), HEM_INIT_OK);
    text = slurp(o.out);
    assert_non_null(strstr(text,
        "csr:\n-----BEGIN CERTIFICATE REQUEST-----\n"
        "MIIBCTCBsAIBADAVMRMwEQYDVQQDDApteS5lbmNlLmRvMCowBQYDK2VwAyEAAQID\n"
        "BAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=\n"
        "-----END CERTIFICATE REQUEST-----\n"));
    free(text);
    fclose(o.out);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* --policy parsing (REQ-TOOL-034): none, each name once, any order (the
 * bits are the same), case-sensitive, no blanks / empty elements / repeats
 * / none in a list; the format names the bits in the device's order. */
static void test_policy_parse_format(void **state)
{
    unsigned bits = 99;
    char buf[64];
    FILE *err = tmpfile();
    (void)state;

    assert_int_equal(hem_policy_parse("none", &bits, err), 0);
    assert_int_equal(bits, 0u);
    assert_string_equal(hem_policy_format(0, buf, sizeof buf), "none");
    assert_int_equal(hem_policy_parse("pubkey_in_list,pubkey_in_search,"
                                      "raw_ecdh_enabled", &bits, err), 0);
    assert_int_equal(bits, (unsigned)(EHEM_POLICY_RAW_ECDH_ENABLED |
                                      EHEM_POLICY_PUBKEY_IN_SEARCH |
                                      EHEM_POLICY_PUBKEY_IN_LIST));
    assert_string_equal(hem_policy_format(bits, buf, sizeof buf),
                        "raw_ecdh_enabled,pubkey_in_search,pubkey_in_list");
    assert_int_equal(hem_policy_parse("pubkey_in_search", &bits, err), 0);
    assert_int_equal(bits, (unsigned)EHEM_POLICY_PUBKEY_IN_SEARCH);
    {
        static const char *const bad[] = {
            "", "foo", "PUBKEY_IN_LIST", "pubkey_in_list,", ",pubkey_in_list",
            "pubkey_in_list,,raw_ecdh_enabled", "pubkey_in_list, raw_ecdh_enabled",
            "pubkey_in_list,pubkey_in_list", "none,pubkey_in_list",
        };
        size_t i;
        for (i = 0; i < sizeof bad / sizeof bad[0]; i++) {
            assert_int_equal(hem_policy_parse(bad[i], &bits, err),
                             HEM_INIT_USAGE);
        }
    }
    assert_true(hem_init_storage_mode_ok(81));
    assert_true(hem_init_storage_mode_ok(163));
    assert_false(hem_init_storage_mode_ok(82));
    assert_false(hem_init_storage_mode_ok(0));
    fclose(err);
}

/* --master-generate prints 24 words once; --reboot waits for the post-init
 * disk format (status `format` "status3" → "done"), reboots and waits
 * seen-down-then-back. */
static void test_generate_and_reboot(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);
    char reply[512];
    make_reply(reply, sizeof reply, ",\"reboot_required\":true");

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_start(fake);                                    /* 0, 1..3 */
    push(fake, 200, INIT_CHALLENGE_JSON);                /* 4 */
    push(fake, 200, reply);                              /* 5 */
    push(fake, 200, STATUS_FMT);                         /* 6: formatting */
    push(fake, 200, STATUS_DONE);                        /* 7: done (uptime 101) */
    push(fake, 200, NULL);                               /* 8: reboot (empty 200) */
    assert_int_equal(fake_transport_push_response(fake, EHEM_ERR_UNREACHABLE, 0, NULL), 0); /* 9 */
    push(fake, 200, STATUS_OK);                          /* 10: back */
    ehem_ctx *ctx = ctx_with(fake);
    FILE *out = tmpfile();
    hem_init_opts o;
    base_opts(&o, out);
    o.master_words = NULL;
    o.master_generate = 1;
    o.reboot = 1;

    assert_int_equal(hem_init_device_run(ctx, &o), HEM_INIT_OK);
    assert_int_equal((int)fake_transport_request_count(fake), 11);
    assert_string_equal(fake_transport_request(fake, 8)->path, "/api/system/reboot");
    assert_non_null(fake_transport_request_header(fake, 8, "Authorization")); /* the cached bearer */

    char *text = slurp(out);
    const char *banner = strstr(text, "MASTER MNEMONIC");
    assert_non_null(banner);
    const char *words = strchr(banner, '\n') + 1;
    int spaces = 0;
    for (const char *p = words; *p != '\n'; p++) {
        spaces += (*p == ' ');
    }
    assert_int_equal(spaces, 23);
    assert_null(strstr(banner + 1, "MASTER MNEMONIC — KEEP"));   /* printed once */
    assert_non_null(strstr(text, "the device formats its disks (status3)"));
    assert_non_null(strstr(text, "disk format done"));
    assert_non_null(strstr(text, "device back"));
    free(text);
    fclose(out);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* --reboot on the virtual HEM: no down gap - the first probe after the
 * reboot answers with uptime 3 < 101 (the last format probe) → back. */
static void test_reboot_lower_uptime(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);
    char reply[512];
    make_reply(reply, sizeof reply, ",\"reboot_required\":true");

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_start(fake);
    push(fake, 200, INIT_CHALLENGE_JSON);
    push(fake, 200, reply);
    push(fake, 200, STATUS_DONE);                        /* 6: uptime 101 */
    push(fake, 200, NULL);                               /* 7: reboot */
    push(fake, 200, STATUS_OK);                          /* 8: uptime 3 */
    ehem_ctx *ctx = ctx_with(fake);
    FILE *out = tmpfile();
    hem_init_opts o;
    base_opts(&o, out);
    o.reboot = 1;

    assert_int_equal(hem_init_device_run(ctx, &o), HEM_INIT_OK);
    assert_int_equal((int)fake_transport_request_count(fake), 9);
    char *text = slurp(out);
    assert_non_null(strstr(text, "device back"));
    assert_null(strstr(text, "formats its disks"));
    free(text);
    fclose(out);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* The disk format never reaches "done" within poll_attempts (4): with
 * --reboot → the reboot is withheld, exit 16, and NO reboot sent; without
 * → a warning, exit 0.
 * verifies: REQ-TOOL-032 (the withheld request) */
/* The userkey claim of one init run with `o` (static copy); `prompt_in` is
 * the scripted terminal (NULL = the prompt off). */
static const char *init_userkey(hem_init_opts *o, const char *prompt_in,
                                int *exit_out, size_t *requests_out)
{
    static char uk[128];
    char reply[512];
    const char *s = NULL;
    ehem_json *claims = NULL;
    ehem_transport *fake = fake_transport_new();
    ehem_ctx *ctx;
    FILE *tin = NULL, *tout = NULL;

    uk[0] = '\0';
    make_reply(reply, sizeof reply, "");
    assert_non_null(fake);
    push_start(fake);
    push(fake, 200, INIT_CHALLENGE_JSON);
    push(fake, 200, reply);
    push(fake, 200, STATUS_DONE);
    ctx = ctx_with(fake);
    if (prompt_in != NULL) {
        tin = tmpfile();
        tout = tmpfile();
        assert_non_null(tin);
        assert_non_null(tout);
        fputs(prompt_in, tin);
        rewind(tin);
        hem_tool_set_prompt_terminal(tin, tout);
    }
    *exit_out = hem_init_device_run(ctx, o);
    *requests_out = fake_transport_request_count(fake);
    if (*exit_out == HEM_INIT_OK) {
        ehem_json *cfg = posted_cfg(fake, 5, &claims);
        assert_true(ehem_json_get_string(cfg, "userkey", &s));
        snprintf(uk, sizeof uk, "%s", s);
        ehem_json_free(claims);
    }
    hem_tool_set_prompt_terminal(NULL, NULL);
    if (tin != NULL) {
        fclose(tin);
        fclose(tout);
    }
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
    return uk;
}

/* verifies: REQ-TOOL-067 / REQ-TOOL-021 rev 6 - with EHEM_PASSPHRASE unset
 * init-device asks twice on the terminal (never stdout); two different
 * answers -> exit 2 with zero requests; equal answers -> the init body
 * carries the user key of that passphrase (the same as the environment's);
 * a usage error asks nothing. */
static void test_passphrase_prompt_twice(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);
    FILE *out = tmpfile();
    hem_init_opts o;
    char env_uk[128];
    int rc;
    size_t nreq;
    char *text;

    base_opts(&o, out);
    snprintf(env_uk, sizeof env_uk, "%s", init_userkey(&o, NULL, &rc, &nreq));
    assert_int_equal(rc, HEM_INIT_OK);
    assert_true(env_uk[0] != '\0');

    base_opts(&o, out);
    o.passphrase = NULL;
    (void)init_userkey(&o, "one\ntwo\n", &rc, &nreq);
    assert_int_equal(rc, HEM_INIT_USAGE);
    assert_int_equal((int)nreq, 0);

    base_opts(&o, out);
    o.passphrase = NULL;
    assert_string_equal(init_userkey(&o, EJWT_FX_PASSPHRASE "\n"
                                     EJWT_FX_PASSPHRASE "\n", &rc, &nreq),
                        env_uk);
    assert_int_equal(rc, HEM_INIT_OK);

    base_opts(&o, out);
    o.passphrase = NULL;
    assert_string_not_equal(init_userkey(&o, "Zq9wrong\nZq9wrong\n", &rc, &nreq),
                            env_uk);
    assert_int_equal(rc, HEM_INIT_OK);

    /* A usage error (no --hostname) asks nothing and sends nothing. */
    base_opts(&o, out);
    o.passphrase = NULL;
    o.hostname = NULL;
    {
        FILE *tin = tmpfile(), *tout = tmpfile();
        ehem_transport *fake = fake_transport_new();
        ehem_ctx *ctx = ctx_with(fake);
        fputs("pw\npw\n", tin);
        rewind(tin);
        hem_tool_set_prompt_terminal(tin, tout);
        assert_int_equal(hem_init_device_run(ctx, &o), HEM_INIT_USAGE);
        assert_int_equal((int)hem_tool_prompt_count(), 0);
        assert_int_equal((int)fake_transport_request_count(fake), 0);
        hem_tool_set_prompt_terminal(NULL, NULL);
        fclose(tin);
        fclose(tout);
        ehem_ctx_destroy(ctx);
        fake_transport_free(fake);
    }

    /* The prompt off (no terminal hook) and no passphrase: exit 2, nothing
     * sent, the message names EHEM_PASSPHRASE. */
    base_opts(&o, out);
    o.passphrase = NULL;
    (void)init_userkey(&o, NULL, &rc, &nreq);
    assert_int_equal(rc, HEM_INIT_USAGE);
    assert_int_equal((int)nreq, 0);
    text = slurp(out);
    assert_non_null(strstr(text, "error: the two passphrases differ"));
    assert_non_null(strstr(text, "error: no passphrase - set EHEM_PASSPHRASE"));
    assert_null(strstr(text, EJWT_FX_PASSPHRASE));
    assert_null(strstr(text, "Zq9wrong"));
    free(text);
    fclose(out);
}

static void test_format_timeout(void **state)
{
    (void)state;
    for (int reboot = 1; reboot >= 0; reboot--) {
        set_now(EJWT_FX_NOW);
        char reply[512];
        make_reply(reply, sizeof reply, ",\"reboot_required\":true");
        ehem_transport *fake = fake_transport_new();
        assert_non_null(fake);
        push_start(fake);
        push(fake, 200, INIT_CHALLENGE_JSON);
        push(fake, 200, reply);
        for (int i = 0; i < 4; i++) {
            push(fake, 200, STATUS_FMT);
        }
        ehem_ctx *ctx = ctx_with(fake);
        FILE *out = tmpfile();
        hem_init_opts o;
        base_opts(&o, out);
        o.reboot = reboot;

        assert_int_equal(hem_init_device_run(ctx, &o),
                         reboot ? HEM_TOOL_EXIT_STATE : HEM_INIT_OK);
        assert_int_equal((int)fake_transport_request_count(fake), 10);
        for (size_t i = 0; i < 10; i++) {
            assert_string_not_equal(fake_transport_request(fake, i)->path,
                                    "/api/system/reboot");
        }
        char *text = slurp(out);
        assert_non_null(strstr(text, reboot ? "did not finish"
                                            : "has not finished yet"));
        free(text);
        fclose(out);
        ehem_ctx_destroy(ctx);
        fake_transport_free(fake);
    }
}

/* verifies: REQ-TOOL-021 rev 7 - Encedo Manager's disk0 default, the pure
 * rule (app/views/personalise.js start(), app/session.js at encedo-manager
 * 05cf964): total = the sum of (last sector + 1) over the status storage
 * entries, GiB = floor(total / 2097152); GiB >= 2 -> clamp(round(GiB / 4),
 * 1, GiB - 1) GiB, x.5 rounding up; otherwise 8388608 - no status, no
 * entries, "0:-", a card under 2 GiB, an entry of another form. */
static int64_t rule(const char *const *entries, size_t n, hem_disk0_why *why,
                    int64_t *gib)
{
    ehem_status_info st;
    memset(&st, 0, sizeof st);
    st.storage = (char **)entries;
    st.storage_count = n;
    return hem_init_default_disk0(&st, why, gib);
}

static void test_disk0_default_rule(void **state)
{
    (void)state;
    static const struct {
        const char *e[2];
        size_t      n;
        int64_t     sectors;
        int64_t     gib;
    } cases[] = {
        { { NULL, NULL },                     0, 8388608, 0 },  /* no storage */
        { { "0:-", NULL },                    1, 8388608, 0 },  /* not mapped */
        { { "134217727:rw", NULL },           1, 16 * 2097152LL, 64 },
        /* encedo-manager dev/serve.mjs: 125829121 + 16777217 sectors */
        { { "125829120:-", "16777216:-" },    2, 17 * 2097152LL, 68 },
        { { "6291455:ro", NULL },             1, 1 * 2097152LL, 3 },  /* 0.75 -> 1 */
        { { "4194303:-", NULL },              1, 1 * 2097152LL, 2 },  /* 0.5 -> 1 = GiB - 1 */
        { { "10485759:-", NULL },             1, 1 * 2097152LL, 5 },  /* 1.25 -> 1 */
        { { "12582911:-", NULL },             1, 2 * 2097152LL, 6 },  /* 1.5 -> 2 */
        { { "14680063:-", NULL },             1, 2 * 2097152LL, 7 },  /* 1.75 -> 2 */
        { { "4194302:-", NULL },              1, 8388608, 0 },  /* under 2 GiB */
        { { "2097151:rw", "2097151:rw" },     2, 1 * 2097152LL, 2 },  /* 1 + 1 GiB */
        { { "134217727:rw", "abc" },          2, 8388608, 0 },  /* garbage */
        { { ":rw", NULL },                    1, 8388608, 0 },
        { { "134217727", NULL },              1, 8388608, 0 },  /* no ':' */
        { { "-134217727:-", NULL },           1, 8388608, 0 },
        { { "1342177270000000:-", NULL },     1, 8388608, 0 },  /* 16 digits */
        { { NULL, NULL },                     1, 8388608, 0 },  /* NULL entry */
    };
    size_t k;
    for (k = 0; k < sizeof cases / sizeof cases[0]; k++) {
        hem_disk0_why why = (hem_disk0_why)99;
        int64_t gib = -1;
        int64_t got = rule(cases[k].e, cases[k].n, &why, &gib);
        if (got != cases[k].sectors || gib != cases[k].gib) {
            fail_msg("case %u: %lld sectors / %lld GiB, want %lld / %lld",
                     (unsigned)k, (long long)got, (long long)gib,
                     (long long)cases[k].sectors, (long long)cases[k].gib);
        }
        assert_int_equal(why, cases[k].gib > 0 ? HEM_DISK0_QUARTER
                                               : HEM_DISK0_UNKNOWN);
        /* never above the card, never below 1 GiB when the card is known */
        if (cases[k].gib > 0) {
            assert_true(got <= (cases[k].gib - 1) * HEM_INIT_SECTORS_PER_GIB);
            assert_true(got >= HEM_INIT_SECTORS_PER_GIB);
        }
    }
    /* The upper clamp for every card from 2 to 4096 GiB (GiB - 1 binds
     * nowhere above 2, where round(0.5) = 1 = GiB - 1). */
    for (k = 2; k <= 4096; k++) {
        char e[32];
        const char *ep[1] = { e };
        snprintf(e, sizeof e, "%lld:-", (long long)k * 2097152LL - 1);
        int64_t got = rule(ep, 1, NULL, NULL);
        assert_true(got >= HEM_INIT_SECTORS_PER_GIB);
        assert_true(got <= ((int64_t)k - 1) * HEM_INIT_SECTORS_PER_GIB);
        assert_true(got == (((int64_t)k + 2) / 4) * HEM_INIT_SECTORS_PER_GIB);
    }
    /* No status at all (an unreadable one): the fallback; NULL outputs. */
    {
        hem_disk0_why why = HEM_DISK0_QUARTER;
        int64_t gib = -1;
        assert_true(hem_init_default_disk0(NULL, &why, &gib) == 8388608);
        assert_int_equal(why, HEM_DISK0_UNKNOWN);
        assert_true(gib == 0);
        assert_true(hem_init_default_disk0(NULL, NULL, NULL) == 8388608);
    }
}

/* verifies: REQ-TOOL-021 rev 7 - init-device without --disk0-size reads the
 * status once, before the check-in: a 64 GiB card -> 16 GiB (33554432
 * sectors) in the init body and the progress line naming the rule; an
 * unreadable status -> the fallback 8388608, and the init goes on. */
static void test_disk0_default_from_status(void **state)
{
    (void)state;
    for (int unreadable = 0; unreadable <= 1; unreadable++) {
        set_now(EJWT_FX_NOW);
        char reply[512];
        make_reply(reply, sizeof reply, "");
        ehem_transport *fake = fake_transport_new();
        assert_non_null(fake);
        if (unreadable) {
            assert_int_equal(fake_transport_push_response(
                                 fake, EHEM_ERR_UNREACHABLE, 0, NULL), 0);
        } else {
            push(fake, 200, STATUS_CARD64);
        }
        push_checkin(fake);
        push(fake, 200, INIT_CHALLENGE_JSON);
        push(fake, 200, reply);
        push(fake, 200, STATUS_DONE);
        ehem_ctx *ctx = ctx_with(fake);
        FILE *out = tmpfile();
        hem_init_opts o;
        base_opts(&o, out);

        assert_int_equal(hem_init_device_run(ctx, &o), HEM_INIT_OK);
        assert_int_equal((int)fake_transport_request_count(fake), 7);
        assert_string_equal(fake_transport_request(fake, 0)->path,
                            "/api/system/status");
        ehem_json *claims = NULL;
        ehem_json *cfg = posted_cfg(fake, 5, &claims);
        int64_t n64 = 0;
        assert_true(ehem_json_get_int64(cfg, "storage_disk0size", &n64));
        assert_true(n64 == (unreadable ? 8388608 : 33554432));
        ehem_json_free(claims);
        char *text = slurp(out);
        assert_non_null(strstr(text, unreadable
            ? "disk0 8388608 sectors (4 GiB, hem-tool's fallback: card "
              "size unknown or under 2 GiB)"
            : "disk0 33554432 sectors (a quarter of the 64 GiB card, Encedo "
              "Manager's default), policy none)"));
        free(text);
        fclose(out);
        ehem_ctx_destroy(ctx);
        fake_transport_free(fake);
    }
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_full_defaults),
        cmocka_unit_test(test_flags_and_csr_out),
        cmocka_unit_test(test_usage_errors),
        cmocka_unit_test(test_master_sources),
        cmocka_unit_test(test_csr_pem_on_stdout),
        cmocka_unit_test(test_policy_parse_format),
        cmocka_unit_test(test_device_exits),
        cmocka_unit_test(test_generate_and_reboot),
        cmocka_unit_test(test_reboot_lower_uptime),
        cmocka_unit_test(test_format_timeout),
        cmocka_unit_test(test_passphrase_prompt_twice),
        cmocka_unit_test(test_disk0_default_rule),
        cmocka_unit_test(test_disk0_default_from_status),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}
