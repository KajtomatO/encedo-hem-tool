/*
 * test_xwing_tool.c — hem-tool `xwing pub` / `xwing encaps` / `xwing decaps`
 * (hem-tool-core xwing_cmd.c) driven offline through the fake transport,
 * with firmware 1.3.x replies shaped as the SDK's tests/unit/test_xwing.c
 * ({alg:"X-Wing", ss, ct} / {alg, ss}) and keymgmt/get records with
 * flag-set types.
 *
 * verifies: REQ-TOOL-044 (stdout is base64 of exactly pk_M || pk_X, MLKEM
 *           first; --hex / --raw [exactly 1216 bytes]; one login whose scope
 *           claim is the two-value set for both gets; a wrong family or a
 *           key without a public part -> 1 naming the type, stdout empty;
 *           KID = KID2, a missing KID2, --hex --raw -> 2 with zero
 *           requests; 404 -> 1 naming the KID; the stderr note on what the
 *           pair serves),
 *           REQ-TOOL-045 (the body is exactly {kid, ext_kid}; stdout exactly
 *           `ct: <b64>\nss: <b64>\n`, --hex the same in hex; --ct-out /
 *           --ss-out hold the raw bytes and their line is absent; KID = KID2
 *           in another case, a malformed KID2 -> 2 with zero requests; one
 *           login for the set - with --mobile one confirmation; 400 / 404 /
 *           406 -> 1, 409 -> 16),
 *           REQ-TOOL-046 (1120 raw bytes from --in and their base64 on
 *           stdin with a newline send the same {kid, ext_kid, ct}; stdout
 *           base64 + newline, --hex, --raw [exactly 32 bytes], --out [stdout
 *           empty]; 1119 / 1121 raw bytes, base64 of 1119, an empty input,
 *           --hex --raw, KID = KID2 -> 2 with zero requests; 400 / 404 /
 *           406 -> 1, 409 -> 16; the help warns about implicit rejection -
 *           test_registry.c),
 *           REQ-TOOL-033 (one acquisition per run), REQ-TOOL-038 (--ss-out
 *           and decaps --out: an existing path is 2, a new file 0600; the
 *           ss: line on a terminal gets one warning; no secret on stderr)
 */
#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L   /* umask, mode_t under -std=c99 */
#endif

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <cmocka.h>

#ifndef _WIN32
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#endif

#include "ehem/ehem.h"
#include "ehem/auth.h"
#include "ehem/crypto.h"
#include "xwing_cmd.h"
#include "secret_out.h"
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
#define ENCAPS_PATH "/api/crypto/pqc/xwing/encaps"
#define DECAPS_PATH "/api/crypto/pqc/xwing/decaps"
#define B64_32 "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="

#define PKM_SEED 0x41
#define PKX_SEED 0x52
#define CT_SEED  0x22
#define SS_SEED  0x77

/* --- plumbing ------------------------------------------------------------ */

static int64_t g_now;
static int64_t test_now_fn(void) { return g_now; }

static void fill(uint8_t *p, size_t n, uint8_t seed)
{
    size_t i;
    for (i = 0; i < n; i++) {
        p[i] = (uint8_t)(seed + i * 13u);
    }
}

static char *b64_of(const uint8_t *p, size_t n)
{
    size_t cap = ehem_b64_std_encoded_len(n) + 1;
    char *s = malloc(cap);
    assert_non_null(s);
    assert_int_not_equal(ehem_b64_std_encode(p, n, s, cap), (size_t)-1);
    return s;
}

static char *b64_fill(size_t n, uint8_t seed)
{
    uint8_t *raw = malloc(n > 0 ? n : 1);
    char *s;
    assert_non_null(raw);
    fill(raw, n, seed);
    s = b64_of(raw, n);
    free(raw);
    return s;
}

static char *hex_of(const uint8_t *p, size_t n)
{
    char *s = malloc(2 * n + 1);
    size_t i;
    assert_non_null(s);
    for (i = 0; i < n; i++) {
        snprintf(s + 2 * i, 3, "%02x", p[i]);
    }
    s[2 * n] = '\0';
    return s;
}

static char *slurp(FILE *f, size_t *n)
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
    if (n != NULL) {
        *n = (size_t)len;
    }
    return b;
}

static FILE *file_with(const void *data, size_t n)
{
    FILE *f = tmpfile();
    assert_non_null(f);
    if (n > 0) {
        assert_int_equal(fwrite(data, 1, n, f), n);
    }
    rewind(f);
    return f;
}

static char g_dir[256];

static const char *path_in_dir(const char *name, char *buf, size_t cap)
{
    snprintf(buf, cap, "%s/hem-xwing-%s", g_dir, name);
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

static uint8_t *read_path(const char *path, size_t *n)
{
    FILE *f = fopen(path, "rb");
    uint8_t *b;
    assert_non_null(f);
    b = (uint8_t *)slurp(f, n);
    fclose(f);
    return b;
}

typedef struct {
    ehem_transport *fake;
    ehem_ctx       *ctx;
    FILE           *out, *err;
} env_t;

static void env_open_mobile(env_t *e, int mobile)
{
    ehem_options opts;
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
    e->ctx = NULL;
    assert_int_equal(ehem_ctx_create("https://hem.local", &opts, &e->ctx),
                     EHEM_OK);
    e->out = tmpfile();
    e->err = tmpfile();
    assert_non_null(e->out);
    assert_non_null(e->err);
}

static void env_open(env_t *e)
{
    env_open_mobile(e, 0);
}

static void env_close(env_t *e)
{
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

/* One full mobile bearer acquisition (test_tool_auth.c's sequence): broker
 * session, device ext/request (the push), broker event/new, event/check
 * with the authreply, device ext/token. */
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

static size_t count_pushes(env_t *e)
{
    size_t i, n = 0, total = fake_transport_request_count(e->fake);
    for (i = 0; i < total; i++) {
        const fake_captured_request *r = fake_transport_request(e->fake, i);
        if (r != NULL && strcmp(r->path, "/api/auth/ext/request") == 0) {
            n++;
        }
    }
    return n;
}

static const char *body_of(env_t *e, size_t i, const char *path)
{
    const fake_captured_request *r = fake_transport_request(e->fake, i);
    assert_non_null(r);
    assert_string_equal(r->path, path);
    assert_non_null(r->body);
    return (const char *)r->body;
}

static void opts_defaults(hem_xwing_opts *o, env_t *e)
{
    memset(o, 0, sizeof *o);
    o->passphrase = EJWT_FX_PASSPHRASE;
    o->kid = KID;
    o->x25519_kid = KID2;
    o->out = e->out;
    o->err = e->err;
}

/* A keymgmt/get record (heap): `type`, and a `pub_len`-byte pubkey (0 =
 * none). */
static char *get_record(const char *type, size_t pub_len, uint8_t seed)
{
    char *p = pub_len > 0 ? b64_fill(pub_len, seed) : NULL;
    size_t cap = 256 + (p != NULL ? strlen(p) : 0);
    char *r = malloc(cap);
    assert_non_null(r);
    if (p != NULL) {
        snprintf(r, cap, "{\"created\":1700000000,\"type\":\"%s\",\"label\":"
                 "\"EHEMTEST x\",\"pubkey\":\"%s\"}", type, p);
    } else {
        snprintf(r, cap, "{\"created\":1700000000,\"type\":\"%s\",\"label\":"
                 "\"EHEMTEST x\"}", type);
    }
    free(p);
    return r;
}

static void push_record(env_t *e, const char *type, size_t pub_len,
                        uint8_t seed)
{
    char *r = get_record(type, pub_len, seed);
    push(e, 200, r);
    free(r);
}

/* --- xwing pub ----------------------------------------------------------- */

static void run_pub(env_t *e, hem_xwing_opts *o)
{
    push_login(e);
    push_record(e, "ATT,PKEY,PQC,MLKEM768", 1184, PKM_SEED);
    push_record(e, "ATT,PKEY,ECDH,CURVE25519", 32, PKX_SEED);
    assert_int_equal(hem_xwing_pub_run(e->ctx, o), HEM_XWING_OK);
}

static void test_pub_outputs(void **state)
{
    env_t e;
    hem_xwing_opts o;
    uint8_t pk[1216];
    char claim[256], *want, *out, *err;
    size_t n;
    (void)state;

    fill(pk, 1184, PKM_SEED);
    fill(pk + 1184, 32, PKX_SEED);

    env_open(&e);
    opts_defaults(&o, &e);
    run_pub(&e, &o);
    /* one login whose claim is the two-value set, then both gets */
    assert_int_equal((int)count_token_posts(e.fake), 1);
    scope_claim_of(e.fake, 1, claim, sizeof claim);
    assert_string_equal(claim, "[\"keymgmt:use:" KID "\",\"keymgmt:use:" KID2
                               "\"]");
    assert_int_equal((int)fake_transport_request_count(e.fake), 4);
    assert_string_equal(fake_transport_request(e.fake, 2)->path,
                        "/api/keymgmt/get/" KID);
    assert_string_equal(fake_transport_request(e.fake, 3)->path,
                        "/api/keymgmt/get/" KID2);
    want = b64_of(pk, sizeof pk);
    out = slurp(e.out, NULL);
    assert_int_equal(strlen(out), strlen(want) + 1);
    assert_memory_equal(out, want, strlen(want));
    assert_int_equal(out[strlen(want)], '\n');
    free(want);
    free(out);
    err = slurp(e.err, NULL);
    assert_non_null(strstr(err, "serves xwing encaps / decaps"));
    free(err);
    env_close(&e);

    env_open(&e);
    opts_defaults(&o, &e);
    o.hex = true;
    run_pub(&e, &o);
    want = hex_of(pk, sizeof pk);
    out = slurp(e.out, NULL);
    assert_memory_equal(out, want, strlen(want));
    assert_string_equal(out + strlen(want), "\n");
    free(want);
    free(out);
    env_close(&e);

    env_open(&e);
    opts_defaults(&o, &e);
    o.raw = true;
    run_pub(&e, &o);
    out = slurp(e.out, &n);
    assert_int_equal((int)n, 1216);
    assert_memory_equal(out, pk, 1216);
    free(out);
    env_close(&e);

    /* an HPKE pair: the note names hpke --x25519-kid */
    env_open(&e);
    opts_defaults(&o, &e);
    push_login(&e);
    push_record(&e, "ATT,PKEY,PQC,HPKE,MLKEM768", 1184, PKM_SEED);
    push_record(&e, "ATT,PKEY,HPKE,CURVE25519", 32, PKX_SEED);
    assert_int_equal(hem_xwing_pub_run(e.ctx, &o), HEM_XWING_OK);
    err = slurp(e.err, NULL);
    assert_non_null(strstr(err, "serves hpke seal / open --x25519-kid"));
    free(err);
    env_close(&e);
}

static void pub_wrong(const char *t1, size_t l1, const char *t2, size_t l2,
                      const char *needle)
{
    env_t e;
    hem_xwing_opts o;
    char *out, *err;
    env_open(&e);
    opts_defaults(&o, &e);
    push_login(&e);
    push_record(&e, t1, l1, PKM_SEED);
    if (t2 != NULL) {
        push_record(&e, t2, l2, PKX_SEED);
    }
    assert_int_equal(hem_xwing_pub_run(e.ctx, &o), HEM_XWING_RUNTIME);
    out = slurp(e.out, NULL);
    assert_string_equal(out, "");
    err = slurp(e.err, NULL);
    if (strstr(err, needle) == NULL) {
        fail_msg("'%s' lacks '%s'", err, needle);
    }
    free(out);
    free(err);
    env_close(&e);
}

static void test_pub_wrong_keys(void **state)
{
    (void)state;
    pub_wrong("ATT,PKEY,PQC,MLKEM512", 800, NULL, 0, "PQC,MLKEM512");
    pub_wrong("ATT,PKEY,ExDSA,ED25519", 32, NULL, 0, "ExDSA,ED25519");
    pub_wrong("ATT,PKEY,PQC,MLKEM768", 1184, "ATT,PKEY,ExDSA,ED25519", 32,
              KID2 " has type ATT,PKEY,ExDSA,ED25519 - X-Wing needs a "
              "CURVE25519 key");
    pub_wrong("ATT,PKEY,PQC,MLKEM768", 1184, "ATT,PKEY,ECDH,CURVE25519", 0,
              "without a public key");
}

static void test_pub_usage_and_404(void **state)
{
    env_t e;
    hem_xwing_opts o;
    char *err;
    (void)state;

    env_open(&e);
    opts_defaults(&o, &e);
    o.x25519_kid = "09BD0958E1499ECFD51EA62A3F49A84C";     /* = KID */
    assert_int_equal(hem_xwing_pub_run(e.ctx, &o), HEM_XWING_USAGE);
    o.x25519_kid = NULL;                                   /* missing */
    assert_int_equal(hem_xwing_pub_run(e.ctx, &o), HEM_XWING_USAGE);
    o.x25519_kid = KID2;
    o.hex = o.raw = true;
    assert_int_equal(hem_xwing_pub_run(e.ctx, &o), HEM_XWING_USAGE);
    o.hex = o.raw = false;
    o.kid = "nothex";
    assert_int_equal(hem_xwing_pub_run(e.ctx, &o), HEM_XWING_USAGE);
    assert_int_equal((int)fake_transport_request_count(e.fake), 0);
    env_close(&e);

    env_open(&e);
    opts_defaults(&o, &e);
    push_login(&e);
    push(&e, 404, "{}");
    assert_int_equal(hem_xwing_pub_run(e.ctx, &o), HEM_XWING_RUNTIME);
    err = slurp(e.err, NULL);
    assert_non_null(strstr(err, "key not found: " KID));
    free(err);
    env_close(&e);
}

/* --- xwing encaps -------------------------------------------------------- */

static void push_encaps_reply(env_t *e)
{
    char *ss = b64_fill(32, SS_SEED), *ct = b64_fill(1120, CT_SEED);
    size_t cap = strlen(ct) + 128;
    char *r = malloc(cap);
    assert_non_null(r);
    snprintf(r, cap, "{\"alg\":\"X-Wing\",\"ss\":\"%s\",\"ct\":\"%s\"}", ss, ct);
    push(e, 200, r);
    free(r);
    free(ss);
    free(ct);
}

static void test_encaps_outputs(void **state)
{
    env_t e;
    hem_xwing_opts o;
    uint8_t ss[32], ct[1120];
    char claim[256], *want, *out, *ss64, *ct64, *sshex, *cthex;
    char ct_path[300], ss_path[300];
    uint8_t *got;
    size_t n;
    (void)state;

    fill(ss, sizeof ss, SS_SEED);
    fill(ct, sizeof ct, CT_SEED);
    ss64 = b64_of(ss, 32);
    ct64 = b64_of(ct, 1120);
    sshex = hex_of(ss, 32);
    cthex = hex_of(ct, 1120);

    env_open(&e);
    opts_defaults(&o, &e);
    push_login(&e);
    push_encaps_reply(&e);
    assert_int_equal(hem_xwing_encaps_run(e.ctx, &o), HEM_XWING_OK);
    assert_string_equal(body_of(&e, 2, ENCAPS_PATH),
                        "{\"kid\":\"" KID "\",\"ext_kid\":\"" KID2 "\"}");
    assert_int_equal((int)count_token_posts(e.fake), 1);
    scope_claim_of(e.fake, 1, claim, sizeof claim);
    assert_string_equal(claim, "[\"keymgmt:use:" KID "\",\"keymgmt:use:" KID2
                               "\"]");
    want = malloc(strlen(ct64) + strlen(ss64) + 16);
    assert_non_null(want);
    snprintf(want, strlen(ct64) + strlen(ss64) + 16, "ct: %s\nss: %s\n",
             ct64, ss64);
    out = slurp(e.out, NULL);
    assert_string_equal(out, want);
    free(out);
    free(want);
    out = slurp(e.err, NULL);
    assert_null(strstr(out, ss64));       /* no secret on stderr */
    assert_null(strstr(out, "warning:"));
    free(out);
    env_close(&e);

    /* --hex */
    env_open(&e);
    opts_defaults(&o, &e);
    o.hex = true;
    push_login(&e);
    push_encaps_reply(&e);
    assert_int_equal(hem_xwing_encaps_run(e.ctx, &o), HEM_XWING_OK);
    want = malloc(strlen(cthex) + strlen(sshex) + 16);
    assert_non_null(want);
    snprintf(want, strlen(cthex) + strlen(sshex) + 16, "ct: %s\nss: %s\n",
             cthex, sshex);
    out = slurp(e.out, NULL);
    assert_string_equal(out, want);
    free(out);
    free(want);
    env_close(&e);

    /* --ct-out (overwrites) and --ss-out (new, 0600): stdout empty. */
    path_in_dir("ct.bin", ct_path, sizeof ct_path);
    path_in_dir("ss.bin", ss_path, sizeof ss_path);
    write_path(ct_path, "old", 3);
    remove(ss_path);
    env_open(&e);
    opts_defaults(&o, &e);
    o.ct_out = ct_path;
    o.ss_out = ss_path;
    push_login(&e);
    push_encaps_reply(&e);
#ifndef _WIN32
    {
        mode_t old = umask(0);
        assert_int_equal(hem_xwing_encaps_run(e.ctx, &o), HEM_XWING_OK);
        umask(old);
    }
    {
        struct stat st;
        assert_int_equal(stat(ss_path, &st), 0);
        assert_int_equal((int)(st.st_mode & 0777), 0600);
    }
#else
    assert_int_equal(hem_xwing_encaps_run(e.ctx, &o), HEM_XWING_OK);
#endif
    out = slurp(e.out, &n);
    assert_int_equal((int)n, 0);
    free(out);
    got = read_path(ct_path, &n);
    assert_int_equal((int)n, 1120);
    assert_memory_equal(got, ct, 1120);
    free(got);
    got = read_path(ss_path, &n);
    assert_int_equal((int)n, 32);
    assert_memory_equal(got, ss, 32);
    free(got);
    env_close(&e);
    remove(ct_path);

    /* only --ss-out: the ct: line stays, the ss: line is absent */
    remove(ss_path);
    env_open(&e);
    opts_defaults(&o, &e);
    o.ss_out = ss_path;
    push_login(&e);
    push_encaps_reply(&e);
    assert_int_equal(hem_xwing_encaps_run(e.ctx, &o), HEM_XWING_OK);
    out = slurp(e.out, NULL);
    assert_non_null(strstr(out, "ct: "));
    assert_null(strstr(out, "ss: "));
    free(out);
    env_close(&e);

    /* an existing --ss-out path: 2, zero requests, the file unchanged */
    env_open(&e);
    opts_defaults(&o, &e);
    o.ss_out = ss_path;
    assert_int_equal(hem_xwing_encaps_run(e.ctx, &o), HEM_XWING_USAGE);
    assert_int_equal((int)fake_transport_request_count(e.fake), 0);
    env_close(&e);
    got = read_path(ss_path, &n);
    assert_int_equal((int)n, 32);
    free(got);
    remove(ss_path);

    /* --ct-out and --ss-out naming one file: 2 before any request, the
     * path not created (the ct would land where the secret should). */
    env_open(&e);
    opts_defaults(&o, &e);
    o.ct_out = ss_path;
    o.ss_out = ss_path;
    assert_int_equal(hem_xwing_encaps_run(e.ctx, &o), HEM_XWING_USAGE);
    assert_int_equal((int)fake_transport_request_count(e.fake), 0);
    out = slurp(e.err, NULL);
    assert_non_null(strstr(out, "name the same file"));
    free(out);
    env_close(&e);
    assert_null(fopen(ss_path, "rb"));

    free(ss64);
    free(ct64);
    free(sshex);
    free(cthex);
}

static int tty_yes(FILE *f) { (void)f; return 1; }

static void test_encaps_terminal_and_usage(void **state)
{
    env_t e;
    hem_xwing_opts o;
    char *err;
    (void)state;

    env_open(&e);
    opts_defaults(&o, &e);
    push_login(&e);
    push_encaps_reply(&e);
    hem_secret_set_tty_hook(tty_yes);
    assert_int_equal(hem_xwing_encaps_run(e.ctx, &o), HEM_XWING_OK);
    hem_secret_set_tty_hook(NULL);
    err = slurp(e.err, NULL);
    assert_non_null(strstr(err, "warning: the shared secret is secret key "
                                "material and is printed on this terminal - "
                                "use --ss-out FILE"));
    assert_null(strstr(strstr(err, "warning:") + 1, "warning:"));
    free(err);
    env_close(&e);

    env_open(&e);
    opts_defaults(&o, &e);
    o.x25519_kid = "09BD0958E1499ECFD51EA62A3F49A84C";    /* = KID, case */
    assert_int_equal(hem_xwing_encaps_run(e.ctx, &o), HEM_XWING_USAGE);
    o.x25519_kid = "5f1e2d3c4b5a69788796a5b4c3d2e1f";     /* 31 chars */
    assert_int_equal(hem_xwing_encaps_run(e.ctx, &o), HEM_XWING_USAGE);
    o.x25519_kid = NULL;
    assert_int_equal(hem_xwing_encaps_run(e.ctx, &o), HEM_XWING_USAGE);
    o.x25519_kid = KID2;
    o.ct_out = "/nonexistent/hem-tool/ct.bin";
    assert_int_equal(hem_xwing_encaps_run(e.ctx, &o), HEM_XWING_USAGE);
    assert_int_equal((int)fake_transport_request_count(e.fake), 0);
    env_close(&e);
}

static int encaps_status(long status)
{
    env_t e;
    hem_xwing_opts o;
    int ret;
    char *out;
    env_open(&e);
    opts_defaults(&o, &e);
    push_login(&e);
    push(&e, status, "{}");
    ret = hem_xwing_encaps_run(e.ctx, &o);
    out = slurp(e.out, NULL);
    assert_string_equal(out, "");
    free(out);
    env_close(&e);
    return ret;
}

static void test_encaps_statuses(void **state)
{
    (void)state;
    assert_int_equal(encaps_status(400), HEM_XWING_RUNTIME);   /* not 2 */
    assert_int_equal(encaps_status(404), HEM_XWING_RUNTIME);
    assert_int_equal(encaps_status(406), HEM_XWING_RUNTIME);
    assert_int_equal(encaps_status(409), HEM_TOOL_EXIT_STATE);
}

/* --mobile: the pair costs ONE confirmation (one push). */
static void test_encaps_mobile_one_push(void **state)
{
    env_t e;
    hem_xwing_opts o;
    (void)state;

    env_open_mobile(&e, 1);
    opts_defaults(&o, &e);
    o.passphrase = NULL;
    o.mobile = true;
    push_mobile_acquisition(&e);
    push_encaps_reply(&e);
    assert_int_equal(hem_xwing_encaps_run(e.ctx, &o), HEM_XWING_OK);
    assert_int_equal((int)count_pushes(&e), 1);
    assert_int_equal((int)ehem_auth_test_acquisitions(e.ctx), 1);
    env_close(&e);

    /* xwing pub under --mobile: one push for both gets */
    env_open_mobile(&e, 1);
    opts_defaults(&o, &e);
    o.passphrase = NULL;
    o.mobile = true;
    push_mobile_acquisition(&e);
    push_record(&e, "ATT,PKEY,PQC,MLKEM768", 1184, PKM_SEED);
    push_record(&e, "ATT,PKEY,ECDH,CURVE25519", 32, PKX_SEED);
    assert_int_equal(hem_xwing_pub_run(e.ctx, &o), HEM_XWING_OK);
    assert_int_equal((int)count_pushes(&e), 1);
    env_close(&e);
}

/* --- xwing decaps -------------------------------------------------------- */

static void push_decaps_reply(env_t *e)
{
    char *ss = b64_fill(32, SS_SEED);
    char r[128];
    snprintf(r, sizeof r, "{\"alg\":\"X-Wing\",\"ss\":\"%s\"}", ss);
    push(e, 200, r);
    free(ss);
}

static void test_decaps_inputs_outputs(void **state)
{
    env_t e;
    hem_xwing_opts o;
    uint8_t ct[1120], ss[32];
    char path[300], *ct64, *ss64, *sshex, *want, *body1, *out, *stdin_text;
    uint8_t *got;
    size_t n;
    FILE *in;
    (void)state;

    fill(ct, sizeof ct, CT_SEED);
    fill(ss, sizeof ss, SS_SEED);
    ct64 = b64_of(ct, sizeof ct);
    ss64 = b64_of(ss, sizeof ss);
    sshex = hex_of(ss, sizeof ss);
    want = malloc(strlen(ct64) + 128);
    assert_non_null(want);
    snprintf(want, strlen(ct64) + 128, "{\"kid\":\"" KID "\",\"ext_kid\":\"" KID2 "\",\"ct\":"
            "\"%s\"}", ct64);

    /* 1120 raw bytes from --in */
    path_in_dir("ct.raw", path, sizeof path);
    write_path(path, ct, sizeof ct);
    env_open(&e);
    opts_defaults(&o, &e);
    o.in_path = path;
    push_login(&e);
    push_decaps_reply(&e);
    assert_int_equal(hem_xwing_decaps_run(e.ctx, &o), HEM_XWING_OK);
    body1 = malloc(strlen(want) + 1);
    assert_non_null(body1);
    snprintf(body1, strlen(want) + 1, "%s", body_of(&e, 2, DECAPS_PATH));
    assert_string_equal(body1, want);
    out = slurp(e.out, NULL);
    {
        char line[64];
        snprintf(line, sizeof line, "%s\n", ss64);
        assert_string_equal(out, line);
    }
    free(out);
    env_close(&e);
    remove(path);

    /* its base64 on stdin, with a trailing newline: the same body; --hex */
    stdin_text = malloc(strlen(ct64) + 3);
    assert_non_null(stdin_text);
    snprintf(stdin_text, strlen(ct64) + 3, "%s\n", ct64);
    in = file_with(stdin_text, strlen(stdin_text));
    env_open(&e);
    opts_defaults(&o, &e);
    o.in = in;
    o.hex = true;
    push_login(&e);
    push_decaps_reply(&e);
    assert_int_equal(hem_xwing_decaps_run(e.ctx, &o), HEM_XWING_OK);
    assert_string_equal(body_of(&e, 2, DECAPS_PATH), body1);
    out = slurp(e.out, NULL);
    assert_memory_equal(out, sshex, 64);
    assert_string_equal(out + 64, "\n");
    free(out);
    env_close(&e);
    fclose(in);

    /* --raw: exactly 32 bytes */
    in = file_with(ct, sizeof ct);
    env_open(&e);
    opts_defaults(&o, &e);
    o.in = in;
    o.raw = true;
    push_login(&e);
    push_decaps_reply(&e);
    assert_int_equal(hem_xwing_decaps_run(e.ctx, &o), HEM_XWING_OK);
    out = slurp(e.out, &n);
    assert_int_equal((int)n, 32);
    assert_memory_equal(out, ss, 32);
    free(out);
    env_close(&e);
    fclose(in);

    /* --out: a new 0600 file, stdout empty */
    path_in_dir("ss.out", path, sizeof path);
    remove(path);
    in = file_with(ct, sizeof ct);
    env_open(&e);
    opts_defaults(&o, &e);
    o.in = in;
    o.out_path = path;
    push_login(&e);
    push_decaps_reply(&e);
#ifndef _WIN32
    {
        mode_t old = umask(0);
        assert_int_equal(hem_xwing_decaps_run(e.ctx, &o), HEM_XWING_OK);
        umask(old);
    }
    {
        struct stat st;
        assert_int_equal(stat(path, &st), 0);
        assert_int_equal((int)(st.st_mode & 0777), 0600);
    }
#else
    assert_int_equal(hem_xwing_decaps_run(e.ctx, &o), HEM_XWING_OK);
#endif
    out = slurp(e.out, &n);
    assert_int_equal((int)n, 0);
    free(out);
    got = read_path(path, &n);
    assert_int_equal((int)n, 32);
    assert_memory_equal(got, ss, 32);
    free(got);
    out = slurp(e.err, NULL);
    assert_null(strstr(out, ss64));
    assert_null(strstr(out, sshex));
    free(out);
    env_close(&e);
    fclose(in);

    /* the same path again: it exists now - 2, zero requests */
    in = file_with(ct, sizeof ct);
    env_open(&e);
    opts_defaults(&o, &e);
    o.in = in;
    o.out_path = path;
    assert_int_equal(hem_xwing_decaps_run(e.ctx, &o), HEM_XWING_USAGE);
    assert_int_equal((int)fake_transport_request_count(e.fake), 0);
    env_close(&e);
    fclose(in);
    remove(path);

    free(stdin_text);
    free(body1);
    free(want);
    free(ct64);
    free(ss64);
    free(sshex);
}

static void decaps_usage(const void *input, size_t n, bool hex, bool raw,
                         const char *kid2)
{
    env_t e;
    hem_xwing_opts o;
    FILE *in = file_with(input, n);
    env_open(&e);
    opts_defaults(&o, &e);
    o.in = in;
    o.hex = hex;
    o.raw = raw;
    o.x25519_kid = kid2;
    o.check_firmware = true;
    assert_int_equal(hem_xwing_decaps_run(e.ctx, &o), HEM_XWING_USAGE);
    assert_int_equal((int)fake_transport_request_count(e.fake), 0);
    env_close(&e);
    fclose(in);
}

static void test_decaps_usage(void **state)
{
    static uint8_t ct[1121];
    char *b64_1119;
    (void)state;

    fill(ct, sizeof ct, CT_SEED);
    decaps_usage(ct, 1119, false, false, KID2);
    decaps_usage(ct, 1121, false, false, KID2);
    b64_1119 = b64_of(ct, 1119);
    decaps_usage(b64_1119, strlen(b64_1119), false, false, KID2);
    free(b64_1119);
    decaps_usage("", 0, false, false, KID2);
    decaps_usage(ct, 1120, true, true, KID2);
    decaps_usage(ct, 1120, false, false, KID);            /* KID = KID2 */
    decaps_usage(ct, 1120, false, false, NULL);           /* no KID2 */
}

static int decaps_status(long status)
{
    env_t e;
    hem_xwing_opts o;
    uint8_t ct[1120];
    FILE *in;
    int ret;
    fill(ct, sizeof ct, CT_SEED);
    in = file_with(ct, sizeof ct);
    env_open(&e);
    opts_defaults(&o, &e);
    o.in = in;
    push_login(&e);
    push(&e, status, "{}");
    ret = hem_xwing_decaps_run(e.ctx, &o);
    env_close(&e);
    fclose(in);
    return ret;
}

static void test_decaps_statuses(void **state)
{
    (void)state;
    assert_int_equal(decaps_status(400), HEM_XWING_RUNTIME);   /* not 2 */
    assert_int_equal(decaps_status(404), HEM_XWING_RUNTIME);
    assert_int_equal(decaps_status(406), HEM_XWING_RUNTIME);
    assert_int_equal(decaps_status(409), HEM_TOOL_EXIT_STATE);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_pub_outputs),
        cmocka_unit_test(test_pub_wrong_keys),
        cmocka_unit_test(test_pub_usage_and_404),
        cmocka_unit_test(test_encaps_outputs),
        cmocka_unit_test(test_encaps_terminal_and_usage),
        cmocka_unit_test(test_encaps_statuses),
        cmocka_unit_test(test_encaps_mobile_one_push),
        cmocka_unit_test(test_decaps_inputs_outputs),
        cmocka_unit_test(test_decaps_usage),
        cmocka_unit_test(test_decaps_statuses),
    };
    const char *tmp = getenv("TMPDIR");
    snprintf(g_dir, sizeof g_dir, "%s", (tmp != NULL && tmp[0] != '\0')
                                            ? tmp : ".");
    return cmocka_run_group_tests(tests, NULL, NULL);
}
