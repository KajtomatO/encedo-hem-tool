/*
 * test_tool_m7.c — the M7 hem-tool subcommands (`keys update`, `logs`,
 * `selftest`) driven offline through the fake transport.
 *
 * verifies: REQ-TOOL-011 (rev 3: per-field update - --label and / or
 *           --descr, an omitted field kept [EHEM_KEY_DESCR_KEEP: no descr
 *           in the body], --descr "" removes it; ONE login for the record
 *           read and the update [REQ-TOOL-033]; the limits checked before
 *           any request; a system record and a pairing's descr read-only →
 *           16; a protected key → literal-YES ritual with --yes ignored;
 *           rename-to-protected warning; unknown kid → 1; device 400 / 404
 *           → 1, 409 → 16),
 *           REQ-TOOL-012 (logs list pagination walk over firmware 1.3.x
 *           pages [offset/total/listed/oldest/newest/current]; stderr
 *           names `current`, the never-listed session file, when given;
 *           logs get verbatim bytes + id guards, a 404 names the id, a 409
 *           names the file as the current
 *           session's only when the listing's `current` is that id - a
 *           409 for another file or on the login of a busy device gets the
 *           state hint; logs key: a host challenge [the os-random hook]
 *           or --challenge, the proof verified locally - "proof: valid",
 *           or "proof: INVALID" and exit 3; a malformed --challenge → 2),
 *           REQ-TOOL-013 (selftest: PASS → exit 0, fls_state != 0 → exit 3,
 *           device error / 409 → exit 1; repo stats rendered; a 1.3.x
 *           CC-mode mask and fls_raw shown when nonzero)
 *
 * Harness mirrors test_keys.c (tmpfile captures, scripted stdin, internal
 * clock/KDF seams for the auth exchange).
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
#include "keys.h"
#include "logs.h"
#include "selftest.h"
#include "osrand.h"
#include "proto_auth.h"
#include "ejwt.h"
#include "transport.h"
#include "fake_transport.h"
#include "tool_auth.h"
#include "fixtures/ejwt_login_vector.h"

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

static void push_login(ehem_transport *fake)
{
    char payload[96], seg[160], resp[768];
    int m;
    size_t sn;
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  CHALLENGE_JSON), 0);
    m = snprintf(payload, sizeof payload, "{\"exp\":%lld,\"k\":\"t\"}",
                 (long long)(EJWT_FX_NOW + 100000));
    sn = ehem_b64url_encode((const uint8_t *)payload, (size_t)m, seg, sizeof seg);
    assert_int_not_equal(sn, (size_t)-1);
    snprintf(resp, sizeof resp, "{\"token\":\"hdr.%s.sig\"}", seg);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, resp), 0);
}

/* A tmpfile pre-filled with `content` and rewound (scripted stdin). */
static FILE *scripted(const char *content)
{
    FILE *f = tmpfile();
    assert_non_null(f);
    if (content != NULL && content[0] != '\0') {
        fwrite(content, 1, strlen(content), f);
    }
    rewind(f);
    return f;
}

static void slurp(FILE *f, char *buf, size_t cap)
{
    size_t n;
    rewind(f);
    n = fread(buf, 1, cap - 1, f);
    buf[n] = '\0';
}

#define KID_A "0000000000000000000000000000000a"
#define KID_P "0000000000000000000000000000000b"

/* The key record of KID_A (ehem_key_get reply): an ordinary key with a
 * stored descr (base64 "AQID"). */
#define GET_ORDINARY \
    "{\"created\":1794823000,\"type\":\"ATT,PKEY,ExDSA,ED25519\"," \
    "\"label\":\"it-key\",\"descr\":\"AQID\",\"updated\":1794823000}"
/* A legacy protected label (a phone pairing before the EXTAID descr rule). */
#define GET_PROTECTED_LABEL \
    "{\"created\":1794822410,\"type\":\"ECDH,CURVE25519\"," \
    "\"label\":\"Pixel 9 (Android)\",\"updated\":1794822410}"
/* A system record (the TLS key) and a pairing record (descr "EXTAIDxx"). */
#define GET_SYSTEM \
    "{\"created\":1794822410,\"type\":\"PKEY,GENERIC_DER\"," \
    "\"label\":\"TLS PrivateKey\",\"updated\":1794822410}"
#define GET_PAIRING \
    "{\"created\":1794822410,\"type\":\"ECDH,CURVE25519\"," \
    "\"label\":\"phone\",\"descr\":\"RVhUQUlEeHg=\",\"updated\":1794822410}"

#include "scope_claim.h"

typedef struct {
    ehem_transport *fake;
    ehem_ctx       *ctx;
    hem_keys_update_opts uo;
    char            out[1024], err[1024];
} upd_run;

/* One keys update of `kid`: login + the record (`get_json`) + an update
 * reply of `status` (0 = none scripted). */
static int update_with(upd_run *r, const char *kid, const char *label,
                       const char *descr, const char *get_json, long status,
                       const char *stdin_s, int assume_yes)
{
    int ret;
    set_now(EJWT_FX_NOW);
    r->fake = fake_transport_new();
    assert_non_null(r->fake);
    if (get_json != NULL) {
        push_login(r->fake);
        assert_int_equal(fake_transport_push_response(r->fake, EHEM_OK, 200,
                                                      get_json), 0);
    }
    if (status != 0) {
        assert_int_equal(fake_transport_push_response(r->fake, EHEM_OK, status,
                                                      NULL), 0);
    }
    r->ctx = ctx_with(r->fake);
    memset(&r->uo, 0, sizeof r->uo);
    r->uo.passphrase = EJWT_FX_PASSPHRASE;
    r->uo.kid = kid;
    r->uo.label = label;
    r->uo.descr = descr;
    r->uo.assume_yes = assume_yes != 0;
    r->uo.out = tmpfile();
    r->uo.err = tmpfile();
    r->uo.in = scripted(stdin_s);
    ret = hem_keys_update_run(r->ctx, &r->uo);
    slurp(r->uo.out, r->out, sizeof r->out);
    slurp(r->uo.err, r->err, sizeof r->err);
    return ret;
}

static void update_end(upd_run *r)
{
    fclose(r->uo.out);
    fclose(r->uo.err);
    fclose(r->uo.in);
    ehem_ctx_destroy(r->ctx);
    fake_transport_free(r->fake);
}

/* --label only: ONE login for keymgmt:use:<kid> + keymgmt:upd (REQ-TOOL-033),
 * the record read, then an update body without descr (EHEM_KEY_DESCR_KEEP:
 * the stored one stays). Sequence: login(0,1) get(2) update(3).
 * verifies: REQ-TOOL-011 rev 3, REQ-TOOL-033 */
static void test_update_label_only(void **state)
{
    upd_run r;
    char claim[256];
    (void)state;

    assert_int_equal(update_with(&r, KID_A, "renamed", NULL, GET_ORDINARY, 200,
                                 "", 0), HEM_KEYS_OK);
    assert_int_equal((int)fake_transport_request_count(r.fake), 4);
    assert_int_equal(count_token_posts(r.fake), 1);
    scope_claim_of(r.fake, 1, claim, sizeof claim);
    assert_string_equal(claim,
                        "[\"keymgmt:use:" KID_A "\",\"keymgmt:upd\"]");
    assert_string_equal(fake_transport_request(r.fake, 2)->path,
                        "/api/keymgmt/get/" KID_A);
    assert_string_equal(fake_transport_request(r.fake, 3)->path,
                        "/api/keymgmt/update");
    assert_string_equal((const char *)fake_transport_request(r.fake, 3)->body,
        "{\"kid\":\"" KID_A "\",\"label\":\"renamed\"}");
    assert_non_null(strstr(r.err, "updated " KID_A ": label 'renamed'"));
    assert_non_null(strstr(r.err, "at the end of keys list"));
    update_end(&r);
}

/* --descr only (no --label): the body has no label; --descr "" removes it
 * (descr ""), any other value replaces it (base64). */
static void test_update_descr_fields(void **state)
{
    upd_run r;
    (void)state;

    assert_int_equal(update_with(&r, KID_A, NULL, "abc", GET_ORDINARY, 200,
                                 "", 0), HEM_KEYS_OK);
    assert_string_equal((const char *)fake_transport_request(r.fake, 3)->body,
        "{\"kid\":\"" KID_A "\",\"descr\":\"YWJj\"}");
    assert_non_null(strstr(r.err, "descr set"));
    update_end(&r);

    assert_int_equal(update_with(&r, KID_A, "renamed", "", GET_ORDINARY, 200,
                                 "", 0), HEM_KEYS_OK);
    assert_string_equal((const char *)fake_transport_request(r.fake, 3)->body,
        "{\"kid\":\"" KID_A "\",\"label\":\"renamed\",\"descr\":\"\"}");
    assert_non_null(strstr(r.err, "descr removed"));
    update_end(&r);
}

/* Local checks → 2 with zero requests: neither field, an empty label, a
 * 65-byte label, a 129-byte descr, a descr starting EXTAID, a bad KID, no
 * passphrase. */
static void test_update_local_checks(void **state)
{
    upd_run r;
    char d129[130];
    (void)state;
    memset(d129, 'd', 129);
    d129[129] = '\0';

    assert_int_equal(update_with(&r, KID_A, NULL, NULL, NULL, 0, "", 0),
                     HEM_KEYS_USAGE);
    assert_int_equal((int)fake_transport_request_count(r.fake), 0);
    update_end(&r);
    assert_int_equal(update_with(&r, KID_A, "", NULL, NULL, 0, "", 0),
                     HEM_KEYS_USAGE);
    update_end(&r);
    assert_int_equal(update_with(&r, KID_A,
                                 "0123456789012345678901234567890123456789"
                                 "0123456789012345678901234", NULL, NULL, 0,
                                 "", 0), HEM_KEYS_USAGE);
    assert_int_equal((int)fake_transport_request_count(r.fake), 0);
    update_end(&r);
    assert_int_equal(update_with(&r, KID_A, NULL, d129, NULL, 0, "", 0),
                     HEM_KEYS_USAGE);
    update_end(&r);
    assert_int_equal(update_with(&r, KID_A, NULL, "EXTAIDxyz", NULL, 0, "", 0),
                     HEM_KEYS_USAGE);
    assert_int_equal((int)fake_transport_request_count(r.fake), 0);
    update_end(&r);
    assert_int_equal(update_with(&r, "nope", "l", NULL, NULL, 0, "", 0),
                     HEM_KEYS_USAGE);
    update_end(&r);
}

/* Device outcomes: the get's 404 → 1 naming the kid (no update); an update
 * 400 → 1 with "rejected"; 404 → 1; 409 → 16. */
static void test_update_device_errors(void **state)
{
    upd_run r;
    (void)state;

    set_now(EJWT_FX_NOW);
    r.fake = fake_transport_new();
    push_login(r.fake);
    assert_int_equal(fake_transport_push_response(r.fake, EHEM_OK, 404, NULL),
                     0);
    r.ctx = ctx_with(r.fake);
    memset(&r.uo, 0, sizeof r.uo);
    r.uo.passphrase = EJWT_FX_PASSPHRASE;
    r.uo.kid = KID_A;
    r.uo.label = "l";
    r.uo.out = tmpfile(); r.uo.err = tmpfile(); r.uo.in = scripted("");
    assert_int_equal(hem_keys_update_run(r.ctx, &r.uo), HEM_KEYS_RUNTIME);
    slurp(r.uo.err, r.err, sizeof r.err);
    assert_non_null(strstr(r.err, "no key with kid " KID_A));
    assert_int_equal((int)fake_transport_request_count(r.fake), 3);
    update_end(&r);

    assert_int_equal(update_with(&r, KID_A, "l", NULL, GET_ORDINARY, 400, "",
                                 0), HEM_KEYS_RUNTIME);
    assert_non_null(strstr(r.err, "http status: 400"));
    /* verifies: REQ-TOOL-037 - a device 400 stays exit 1 and says so */
    assert_non_null(strstr(r.err, "rejected"));
    update_end(&r);

    assert_int_equal(update_with(&r, KID_A, "l", NULL, GET_ORDINARY, 404, "",
                                 0), HEM_KEYS_RUNTIME);
    update_end(&r);

    /* verifies: REQ-TOOL-032 - a state refusal: 16. */
    assert_int_equal(update_with(&r, KID_A, "l", NULL, GET_ORDINARY, 409, "",
                                 0), HEM_TOOL_EXIT_STATE);
    assert_non_null(strstr(r.err, "EHEM_ERR_STATE"));
    assert_non_null(strstr(r.err, "hem-tool status"));
    update_end(&r);
}

/* Read-only records (REQ-TOOL-011 / 005): a system record → 16, no update
 * sent; a pairing's descr → 16; a pairing's label may change (with the
 * protected ritual). */
static void test_update_read_only_records(void **state)
{
    upd_run r;
    (void)state;

    assert_int_equal(update_with(&r, KID_P, "x", NULL, GET_SYSTEM, 0, "", 0),
                     HEM_TOOL_EXIT_STATE);
    assert_int_equal((int)fake_transport_request_count(r.fake), 3);
    assert_non_null(strstr(r.err, "read-only system record"));
    update_end(&r);

    assert_int_equal(update_with(&r, KID_P, NULL, "new", GET_PAIRING, 0, "",
                                 0), HEM_TOOL_EXIT_STATE);
    assert_int_equal((int)fake_transport_request_count(r.fake), 3);
    assert_non_null(strstr(r.err, "pairing's descr is read-only"));
    update_end(&r);

    assert_int_equal(update_with(&r, KID_P, "my phone", NULL, GET_PAIRING, 200,
                                 "YES\n", 0), HEM_KEYS_OK);
    assert_int_equal((int)fake_transport_request_count(r.fake), 4);
    assert_non_null(strstr(r.out, "ABOUT TO CHANGE A PROTECTED"));
    update_end(&r);
}

/* Protected key (legacy label): anything but the literal YES skips with exit
 * 0 and no update; --yes is ignored; YES proceeds. */
static void test_update_protected_ritual(void **state)
{
    upd_run r;
    (void)state;

    assert_int_equal(update_with(&r, KID_P, "innocent name", NULL,
                                 GET_PROTECTED_LABEL, 0, "yes\n", 1),
                     HEM_KEYS_OK);
    assert_int_equal((int)fake_transport_request_count(r.fake), 3);
    assert_non_null(strstr(r.out, "skipped protected key"));
    update_end(&r);

    assert_int_equal(update_with(&r, KID_P, "innocent name", NULL,
                                 GET_PROTECTED_LABEL, 200, "YES\n", 0),
                     HEM_KEYS_OK);
    assert_int_equal((int)fake_transport_request_count(r.fake), 4);
    assert_string_equal(fake_transport_request(r.fake, 3)->path,
                        "/api/keymgmt/update");
    update_end(&r);
}

/* Renaming an ordinary key TO a protected-looking label warns on err. */
static void test_update_rename_to_protected_warns(void **state)
{
    upd_run r;
    (void)state;

    assert_int_equal(update_with(&r, KID_A, "Pixel 9 (Android)", NULL,
                                 GET_ORDINARY, 200, "", 0), HEM_KEYS_OK);
    assert_non_null(strstr(r.err, "PROTECTED"));
    update_end(&r);
}

/* -------------------------------------------------------------------------- */
/* logs (REQ-TOOL-012)                                                        */
/* -------------------------------------------------------------------------- */

static void test_logs_list_walks_pages(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake);
    /* Firmware 1.3.x pages (OAS 1.3.1 8130-8136), cut at 2 ids here. */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"offset\":0,\"total\":4,\"listed\":2,\"oldest\":\"62310b2b\","
        "\"newest\":\"62334f10\",\"current\":\"6233a1d0\","
        "\"id\":[\"62310b2b\",\"6231a0c4\"]}"), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"offset\":2,\"total\":4,\"listed\":2,\"oldest\":\"62310b2b\","
        "\"newest\":\"62334f10\",\"current\":\"6233a1d0\","
        "\"id\":[\"62324f10\",\"62334f10\"]}"), 0);

    ehem_ctx *ctx = ctx_with(fake);
    hem_logs_opts lo;
    memset(&lo, 0, sizeof lo);
    lo.passphrase = EJWT_FX_PASSPHRASE;
    lo.out = tmpfile(); lo.err = tmpfile();

    assert_int_equal(hem_logs_list_run(ctx, &lo), HEM_LOGS_OK);
    assert_string_equal(fake_transport_request(fake, 2)->path,
                        "/api/logger/list/0");
    assert_string_equal(fake_transport_request(fake, 3)->path,
                        "/api/logger/list/2");

    char buf[256];
    slurp(lo.out, buf, sizeof buf);
    assert_string_equal(buf, "62310b2b\n6231a0c4\n62324f10\n62334f10\n");
    slurp(lo.err, buf, sizeof buf);
    assert_non_null(strstr(buf, "total: 4"));
    /* The session's file is never listed: stderr names it (live: the
     * playground's listing omits it too). */
    assert_non_null(strstr(buf, "current session: 6233a1d0 (open - "
                                "downloadable after the next power-up)"));

    fclose(lo.out); fclose(lo.err);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* A listing without `current` (an empty log store): no current line, and
 * stdout stays empty. */
static void test_logs_list_without_current(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"offset\":0,\"total\":0,\"listed\":0,\"id\":[]}"), 0);

    ehem_ctx *ctx = ctx_with(fake);
    hem_logs_opts lo;
    memset(&lo, 0, sizeof lo);
    lo.passphrase = EJWT_FX_PASSPHRASE;
    lo.out = tmpfile(); lo.err = tmpfile();

    assert_int_equal(hem_logs_list_run(ctx, &lo), HEM_LOGS_OK);
    char buf[256];
    slurp(lo.out, buf, sizeof buf);
    assert_string_equal(buf, "");
    slurp(lo.err, buf, sizeof buf);
    assert_non_null(strstr(buf, "total: 0"));
    assert_null(strstr(buf, "current session:"));

    fclose(lo.out); fclose(lo.err);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

static void test_logs_get(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    /* A format-v2 file (firmware 1.3.x), verbatim. */
    static const char LOG_TEXT[] =
        "# Encedo nGINE FW v1.3.1\r\n"
        "0|62310b2b|0|0|v2|AAAA|c2ln\r\n"
        "1|62310b2c|11|0|alice||c2ln\r\n";

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  LOG_TEXT), 0);

    ehem_ctx *ctx = ctx_with(fake);
    hem_logs_opts lo;
    memset(&lo, 0, sizeof lo);
    lo.passphrase = EJWT_FX_PASSPHRASE;
    lo.out = tmpfile(); lo.err = tmpfile();

    /* get → verbatim bytes on out. */
    assert_int_equal(hem_logs_get_run(ctx, &lo, "62310b2b", NULL), HEM_LOGS_OK);
    char buf[512];
    slurp(lo.out, buf, sizeof buf);
    assert_string_equal(buf, LOG_TEXT);

    /* id guards → usage, no wire traffic. */
    size_t before = fake_transport_request_count(fake);
    assert_int_equal(hem_logs_get_run(ctx, &lo, NULL, NULL), HEM_LOGS_USAGE);
    assert_int_equal(hem_logs_get_run(ctx, &lo, "../x", NULL), HEM_LOGS_USAGE);
    /* verifies: REQ-TOOL-012 - an id that is not 8 hex digits: nothing
     * sent (checked before the login and the firmware check). */
    assert_int_equal(hem_logs_get_run(ctx, &lo, "1234", NULL), HEM_LOGS_USAGE);
    assert_int_equal(hem_logs_get_run(ctx, &lo, "62310b2g", NULL),
                     HEM_LOGS_USAGE);
    assert_int_equal((int)fake_transport_request_count(fake), (int)before);

    fclose(lo.out); fclose(lo.err);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* The SDK's logger-proof vectors (tests/unit/test_logger_storage.c): the
 * RFC 8032 TEST 1 key, its proof over "encedo-logger-key:v1:" + a 32-byte
 * nonce, and over the label + bytes 0x00..0x3f. */
#define PROOF_PUB_B64     "11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo="
#define PROOF_NONCE32_HEX \
    "d4c8d1b2bf6d3587af6a536af2b6ff82ea2c41ce3ff49b646f6b4322113460e1"
#define PROOF_NONCE32_B64 "1MjRsr9tNYevalNq8rb/guosQc4/9Jtkb2tDIhE0YOE="
#define PROOF_NONCE32_URL "1MjRsr9tNYevalNq8rb_guosQc4_9Jtkb2tDIhE0YOE"
#define PROOF_SIG_LABEL32_B64 \
    "xAx+8dUBFIqAkFBBYFlXdpy/X+hO0M0pHkfpz8HQTBcXU5OVL5ueJW//OrUlR8kU7moxS+t6c3a+F8Qp2Du0CA=="
/* The firmware 1.2.2 form (no label): does not verify as a 1.3.x proof. */
#define PROOF_SIG_RAW32_B64 \
    "pmdzQVjcqLesmV4rcYIFwXlwZ4m5HPnHGvTq9yZIKzwueyb5fjM7byzrONTrhrmmQ4pln6ojw0a6GF7JZCGIDg=="
#define SEQ64_HEX \
    "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f" \
    "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f"
#define SEQ64_STD \
    "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4vMDEy" \
    "MzQ1Njc4OTo7PD0+Pw=="
#define PROOF_SIG_LABEL64_B64 \
    "rQ0p4OdKFm13+5rsvxGttQTelS6LiXPmHUKebTA8AYF3uKYquXX4VziaXwczpMcyfY0x" \
    "c6LXYfpB30UiWSwjBg=="

/* The host-random hook: the 32-byte nonce of the SDK vector. */
static int fixed_nonce32(uint8_t *buf, size_t n)
{
    static const char hex[] = PROOF_NONCE32_HEX;
    size_t i;
    if (n != 32) {
        return -1;
    }
    for (i = 0; i < n; i++) {
        unsigned v;
        sscanf(hex + 2 * i, "%2x", &v);
        buf[i] = (uint8_t)v;
    }
    return 0;
}
static int failing_rng(uint8_t *buf, size_t n)
{
    (void)buf; (void)n;
    return -1;
}

static int logs_key_once(const char *challenge, const char *reply,
                         ehem_transport **fake_out, char *out, char *err,
                         size_t cap)
{
    ehem_transport *fake = fake_transport_new();
    ehem_ctx *ctx;
    hem_logs_opts lo;
    int ret;
    assert_non_null(fake);
    set_now(EJWT_FX_NOW);
    if (reply != NULL) {
        push_login(fake);
        assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                      reply), 0);
    }
    ctx = ctx_with(fake);
    memset(&lo, 0, sizeof lo);
    lo.passphrase = EJWT_FX_PASSPHRASE;
    lo.challenge_hex = challenge;
    lo.out = tmpfile(); lo.err = tmpfile();
    ret = hem_logs_key_run(ctx, &lo);
    slurp(lo.out, out, cap);
    slurp(lo.err, err, cap);
    fclose(lo.out); fclose(lo.err);
    ehem_ctx_destroy(ctx);
    *fake_out = fake;
    return ret;
}

/* logs key (REQ-TOOL-012 rev 3): the challenge is the host's (the hook
 * here), sent in the path; the proof verifies locally; key / nonce /
 * nonce_signed and the verdict printed.
 * verifies: REQ-TOOL-012 */
static void test_logs_key_host_challenge_verified(void **state)
{
    ehem_transport *fake;
    char out[1024], err[1024];
    (void)state;

    hem_tool_os_random_set_hook(fixed_nonce32);
    assert_int_equal(logs_key_once(NULL,
        "{\"key\":\"" PROOF_PUB_B64 "\",\"nonce\":\"" PROOF_NONCE32_B64 "\","
        "\"nonce_signed\":\"" PROOF_SIG_LABEL32_B64 "\"}",
        &fake, out, err, sizeof out), HEM_LOGS_OK);
    hem_tool_os_random_set_hook(NULL);
    assert_string_equal(fake_transport_request(fake, 2)->path,
                        "/api/logger/key/" PROOF_NONCE32_URL);
    assert_non_null(strstr(out, "key:          " PROOF_PUB_B64 "\n"));
    assert_non_null(strstr(out, "nonce:        " PROOF_NONCE32_B64 "\n"));
    assert_non_null(strstr(out, "nonce_signed: xAx+8dUB"));
    assert_non_null(strstr(out, "proof: valid (fresh challenge, 32 bytes)"));
    assert_non_null(strstr(err, "not that the key belongs"));
    fake_transport_free(fake);
}

/* --challenge: the auditor's 64 bytes; a proof that does not verify (the
 * firmware 1.2.2 form, no label) → "proof: INVALID", exit 3; a malformed
 * --challenge → 2 and the host RNG failing → 1, both with no request. */
static void test_logs_key_challenge_and_invalid(void **state)
{
    ehem_transport *fake;
    char out[1024], err[1024];
    (void)state;

    assert_int_equal(logs_key_once(SEQ64_HEX,
        "{\"key\":\"" PROOF_PUB_B64 "\",\"nonce\":\"" SEQ64_STD "\","
        "\"nonce_signed\":\"" PROOF_SIG_LABEL64_B64 "\"}",
        &fake, out, err, sizeof out), HEM_LOGS_OK);
    assert_non_null(strstr(out, "proof: valid (fresh challenge, 64 bytes)"));
    fake_transport_free(fake);

    hem_tool_os_random_set_hook(fixed_nonce32);
    assert_int_equal(logs_key_once(NULL,
        "{\"key\":\"" PROOF_PUB_B64 "\",\"nonce\":\"" PROOF_NONCE32_B64 "\","
        "\"nonce_signed\":\"" PROOF_SIG_RAW32_B64 "\"}",
        &fake, out, err, sizeof out), HEM_LOGS_PROOF);
    hem_tool_os_random_set_hook(NULL);
    assert_non_null(strstr(out, "proof: INVALID"));
    assert_null(strstr(out, "proof: valid"));
    fake_transport_free(fake);

    assert_int_equal(logs_key_once("abcd", NULL, &fake, out, err, sizeof out),
                     HEM_LOGS_USAGE);
    assert_int_equal((int)fake_transport_request_count(fake), 0);
    assert_non_null(strstr(err, "64..128 hex digits"));
    fake_transport_free(fake);
    assert_int_equal(logs_key_once(SEQ64_HEX "00", NULL, &fake, out, err,
                                   sizeof out), HEM_LOGS_USAGE);
    fake_transport_free(fake);
    {
        char bad[sizeof SEQ64_HEX];
        memcpy(bad, SEQ64_HEX, sizeof bad);
        bad[0] = 'z';                            /* not a hex digit */
        assert_int_equal(logs_key_once(bad, NULL, &fake, out, err,
                                       sizeof out), HEM_LOGS_USAGE);
        fake_transport_free(fake);
    }

    hem_tool_os_random_set_hook(failing_rng);
    assert_int_equal(logs_key_once(NULL, NULL, &fake, out, err, sizeof out),
                     HEM_LOGS_RUNTIME);
    hem_tool_os_random_set_hook(NULL);
    assert_int_equal((int)fake_transport_request_count(fake), 0);
    fake_transport_free(fake);
}

/* The real host generator fills the buffer (two draws differ). */
static void test_os_random_real(void **state)
{
    uint8_t a[32], b[32];
    (void)state;
    assert_int_equal(hem_tool_os_random(a, sizeof a), 0);
    assert_int_equal(hem_tool_os_random(b, sizeof b), 0);
    assert_memory_not_equal(a, b, sizeof a);
}

/* logs list: 409 (not initialised / busy) → 1 with the state hint; 404 (EPA
 * build) → 1 naming the EPA case. logs get: a 409 for the id the listing
 * names as `current` = the current session's file, open for writing → 1
 * naming it; a 409 for another id, or a 409 on the login (a busy device:
 * software install / disk format) → 1 with the state hint and NOT the
 * session line; 404 → 1. */
static void test_logs_device_errors(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);
    static const char PAGE1[] =
        "{\"offset\":0,\"total\":4,\"listed\":1,\"oldest\":\"62310b2b\","
        "\"newest\":\"62334f10\",\"current\":\"6233A1D0\","
        "\"id\":[\"62310b2b\"]}";

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake);                                       /* list: 409 */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 409, NULL), 0);
    push_login(fake);                                       /* list: 404 */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 404, NULL), 0);
    push_login(fake);                       /* get current: 409, then list */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 409, NULL), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, PAGE1), 0);
    push_login(fake);                       /* get older: 409, then list */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 409, NULL), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, PAGE1), 0);
    /* get on a busy device: the login challenge answers 409 (and again for
     * the listing's login). */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 409, NULL), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 409, NULL), 0);
    push_login(fake);                                       /* get: 404 */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 404, NULL), 0);
    push_login(fake);                                       /* get: 400 */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 400, NULL), 0);

    ehem_ctx *ctx = ctx_with(fake);
    hem_logs_opts lo;
    char buf[1024];
    size_t before;
    memset(&lo, 0, sizeof lo);
    lo.passphrase = EJWT_FX_PASSPHRASE;
    lo.out = tmpfile(); lo.err = tmpfile();

    /* verifies: REQ-TOOL-032 (logs list 409 → 16; the current session's
     * file → 16 with the power-up line; a busy login → 16) */
    assert_int_equal(hem_logs_list_run(ctx, &lo), HEM_TOOL_EXIT_STATE);
    slurp(lo.err, buf, sizeof buf);
    assert_non_null(strstr(buf, "EHEM_ERR_STATE"));
    assert_non_null(strstr(buf, "current state"));

    fclose(lo.err); lo.err = tmpfile();
    assert_int_equal(hem_logs_list_run(ctx, &lo), HEM_LOGS_RUNTIME);
    slurp(lo.err, buf, sizeof buf);
    assert_non_null(strstr(buf, "not available on this device"));

    /* The current session's file (the listing's `current`, either case). */
    fclose(lo.err); lo.err = tmpfile();
    before = fake_transport_request_count(fake);
    assert_int_equal(hem_logs_get_run(ctx, &lo, "6233a1d0", NULL),
                     HEM_TOOL_EXIT_STATE);
    slurp(lo.err, buf, sizeof buf);
    assert_non_null(strstr(buf, "the log file of the current session is "
                                "still open - download it after the next "
                                "power-up"));
    assert_non_null(strstr(buf, "in use by the current session - see "
                                "hem-tool status"));
    assert_int_equal((int)(fake_transport_request_count(fake) - before), 4);
    assert_string_equal(fake_transport_request(fake, before + 2)->path,
                        "/api/logger/6233a1d0");
    assert_string_equal(fake_transport_request(fake, before + 3)->path,
                        "/api/logger/list/0/1");

    /* A 409 for another file: not the session's - the state hint. */
    fclose(lo.err); lo.err = tmpfile();
    assert_int_equal(hem_logs_get_run(ctx, &lo, "62310b2b", NULL),
                     HEM_TOOL_EXIT_STATE);
    slurp(lo.err, buf, sizeof buf);
    assert_null(strstr(buf, "still open"));
    assert_non_null(strstr(buf, "current state"));

    /* A busy device: the login's 409 - the state hint, no session line. */
    fclose(lo.err); lo.err = tmpfile();
    assert_int_equal(hem_logs_get_run(ctx, &lo, "62310b2b", NULL),
                     HEM_TOOL_EXIT_STATE);
    slurp(lo.err, buf, sizeof buf);
    assert_non_null(strstr(buf, "EHEM_ERR_STATE"));
    assert_null(strstr(buf, "still open"));
    assert_non_null(strstr(buf, "current state"));

    fclose(lo.err); lo.err = tmpfile();
    assert_int_equal(hem_logs_get_run(ctx, &lo, "62310b2b", NULL),
                     HEM_LOGS_RUNTIME);
    slurp(lo.err, buf, sizeof buf);
    /* A get 404 names the id (no such file; or an EPA build). */
    assert_non_null(strstr(buf, "no log file 62310b2b on the device"));

    /* verifies: REQ-TOOL-037 - a device 400 is exit 1 and says so. */
    fclose(lo.err); lo.err = tmpfile();
    assert_int_equal(hem_logs_get_run(ctx, &lo, "62310b2b", NULL),
                     HEM_LOGS_RUNTIME);
    slurp(lo.err, buf, sizeof buf);
    assert_non_null(strstr(buf, "the device rejected the request (HTTP 400)"));
    /* Every scripted answer consumed: 3 + 3 + 4 + 4 + 2 + 3 + 3. */
    assert_int_equal((int)fake_transport_request_count(fake), 22);

    slurp(lo.out, buf, sizeof buf);
    assert_string_equal(buf, "");
    fclose(lo.out); fclose(lo.err);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* -------------------------------------------------------------------------- */
/* selftest (REQ-TOOL-013)                                                    */
/* -------------------------------------------------------------------------- */

static void test_selftest_verdict_exit_codes(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    /* One login exchange per run (ehem_login drops the cache). */
    push_login(fake);
    /* The OAS 1.3.1 example (SDK test_config.c SELFTEST_OAS): CC mode,
     * every runtime test on. */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"last_selftest_ts\":0,\"last_fls_state\":0,"
        "\"last_entropytest_ts\":1792922000,\"last_kat_ts\":1792922000,"
        "\"fls_state\":0,\"selftest_ts\":1792922400,\"cc_mode\":0,"
        "\"fls_raw\":0,\"selftests\":{\"kat\":true,\"trng\":true,"
        "\"temp\":true,\"integrity\":true},"
        "\"repo_stats\":{\"total\":12,\"deleted\":1,\"invalid\":0,"
        "\"fragmented\":0,\"freeslots\":240},\"se_state\":0}"), 0);
    push_login(fake);
    /* A failure state (TRNG bit), a KAT already running. */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"last_selftest_ts\":1792922400,\"last_fls_state\":0,"
        "\"last_entropytest_ts\":1792922000,\"last_kat_ts\":1792922000,"
        "\"kat_busy\":true,\"fls_state\":2,\"selftest_ts\":1792922401,"
        "\"cc_mode\":0,\"fls_raw\":2,\"selftests\":{\"kat\":true,"
        "\"trng\":true,\"temp\":true,\"integrity\":true},\"se_state\":0}"), 0);
    push_login(fake);
    /* TRNG + temperature disabled by the CC-mode mask: their failures reach
     * fls_raw only - the verdict stays PASS, both values are shown. */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"last_selftest_ts\":0,\"last_fls_state\":0,"
        "\"last_entropytest_ts\":0,\"last_kat_ts\":1792922000,"
        "\"fls_state\":0,\"selftest_ts\":1792922402,\"cc_mode\":6,"
        "\"fls_raw\":2,\"selftests\":{\"kat\":true,\"trng\":false,"
        "\"temp\":false,\"integrity\":true}}"), 0);
    push_login(fake);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 500,
        NULL), 0);
    push_login(fake);
    /* Another on-demand run in progress / busy. */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 409,
        NULL), 0);

    ehem_ctx *ctx = ctx_with(fake);
    hem_selftest_opts so;
    memset(&so, 0, sizeof so);
    so.passphrase = EJWT_FX_PASSPHRASE;
    so.out = tmpfile(); so.err = tmpfile();

    assert_int_equal(hem_selftest_run(ctx, &so), HEM_SELFTEST_OK);
    char buf[1024];
    slurp(so.out, buf, sizeof buf);
    assert_non_null(strstr(buf, "PASS"));
    assert_non_null(strstr(buf, "free slots"));
    assert_non_null(strstr(buf, "240"));
    assert_null(strstr(buf, "CC mode"));     /* 0: every test on, not shown */
    assert_null(strstr(buf, "fls_raw"));

    fclose(so.out);
    so.out = tmpfile();
    assert_int_equal(hem_selftest_run(ctx, &so), HEM_SELFTEST_FAILSTATE);
    slurp(so.out, buf, sizeof buf);
    assert_non_null(strstr(buf, "FAIL"));
    assert_non_null(strstr(buf, "KAT running"));

    fclose(so.out);
    so.out = tmpfile();
    assert_int_equal(hem_selftest_run(ctx, &so), HEM_SELFTEST_OK);
    slurp(so.out, buf, sizeof buf);
    assert_non_null(strstr(buf, "selftest: PASS"));
    assert_non_null(strstr(buf, "0x06 (runtime tests disabled: TRNG, temperature)"));
    /* The 1.3.x per-test flags (REQ-TOOL-013 follow-up). */
    assert_non_null(strstr(buf, "runtime tests        KAT on, TRNG off, "
                                "temperature off, integrity on"));
    assert_non_null(strstr(buf, "fls_raw"));
    assert_null(strstr(buf, "key repository"));   /* no repo_stats */

    assert_int_equal(hem_selftest_run(ctx, &so), HEM_SELFTEST_RUNTIME);

    /* verifies: REQ-TOOL-032 - a concurrent run's 409 is exit 16. */
    fclose(so.err);
    so.err = tmpfile();
    assert_int_equal(hem_selftest_run(ctx, &so), HEM_TOOL_EXIT_STATE);
    slurp(so.err, buf, sizeof buf);
    assert_non_null(strstr(buf, "EHEM_ERR_STATE"));
    assert_non_null(strstr(buf, "another self-test is running"));

    /* Missing passphrase → usage. */
    so.passphrase = NULL;
    assert_int_equal(hem_selftest_run(ctx, &so), HEM_SELFTEST_USAGE);

    fclose(so.out); fclose(so.err);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_update_label_only),
        cmocka_unit_test(test_update_descr_fields),
        cmocka_unit_test(test_update_local_checks),
        cmocka_unit_test(test_update_device_errors),
        cmocka_unit_test(test_update_read_only_records),
        cmocka_unit_test(test_update_protected_ritual),
        cmocka_unit_test(test_update_rename_to_protected_warns),
        cmocka_unit_test(test_logs_list_walks_pages),
        cmocka_unit_test(test_logs_list_without_current),
        cmocka_unit_test(test_logs_get),
        cmocka_unit_test(test_logs_key_host_challenge_verified),
        cmocka_unit_test(test_logs_key_challenge_and_invalid),
        cmocka_unit_test(test_os_random_real),
        cmocka_unit_test(test_logs_device_errors),
        cmocka_unit_test(test_selftest_verdict_exit_codes),
    };
    if (ehem_global_init() != EHEM_OK) {
        return 1;
    }
    int failed = cmocka_run_group_tests(tests, NULL, NULL);
    ehem_global_cleanup();
    return failed;
}
