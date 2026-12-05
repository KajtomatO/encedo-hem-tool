/*
 * test_hpke_tool.c — hem-tool `hpke seal` / `hpke open` (hem-tool-core
 * hpke_cmd.c) driven offline through the fake transport, with firmware 1.3.x
 * replies shaped as the SDK's tests/unit/test_hpke.c (seal_reply / the open
 * reply {mode, suite, kem, kdf, aead, plaintext}).
 *
 * verifies: REQ-TOOL-041 (seal bodies: KID {kid, msg}; the X-Wing pair
 *           {kid, ext_kid, msg} under ONE login whose scope claim is the
 *           two-value set; --peer-pub {pubkey, kem, msg} with one
 *           keymgmt:search login; --kdf / --aead / --info / --aad members;
 *           --in and stdin give the same bytes, a NUL included; stdout is
 *           the conformance write vector; --enc-out / --ct-out hold the raw
 *           values with stdout empty; every usage case exits 2 with zero
 *           requests; msg 2048 / info 128 / aad 256 are sent; device 400 ->
 *           1 (not 2), 403 -> 1 naming HPKE, 404 -> 1 naming the KID, 406 ->
 *           1, 409 -> 16; the firmware check comes after the local checks),
 *           REQ-TOOL-042 (open bodies: an envelope from --in and from stdin
 *           -> {kid, kdf, aead, enc, ct} with the envelope's values, plus
 *           ext_kid / info / aad; --enc / --ct without --kdf / --aead ->
 *           {kid, enc, ct}; stdout exactly the plaintext bytes; 406 -> 3
 *           naming the causes; 400 -> 1, 403 -> 1 naming HPKE, 404 -> 1,
 *           409 -> 16; the usage cases (a malformed envelope included) exit 2
 *           with zero requests; enc 1 / 1568 and ct 17 / 2064 are sent;
 *           --out writes a new 0600 file, an existing path is 2),
 *           REQ-TOOL-033 (one login per run: KID, the pair, --peer-pub),
 *           REQ-TOOL-037 (a device 400 is exit 1),
 *           REQ-TOOL-038 (hpke open's plaintext: new file only, 0600, the
 *           terminal warning; no secret on stderr),
 *           REQ-TOOL-040 (--info hex:0 / an unprefixed value refused, the
 *           caps by file: values)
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
#include "hpke_cmd.h"
#include "secret_out.h"
#include "proto_auth.h"
#include "ejwt.h"
#include "json.h"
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
#define SEAL_PATH "/api/crypto/hpke/seal"
#define OPEN_PATH "/api/crypto/hpke/open"

#define SUITE_X25519 "\"mode\":\"base\",\"suite\":\"0020-0001-0003\"," \
                     "\"kem\":\"DHKEM-X25519\",\"kdf\":\"HKDF-SHA256\"," \
                     "\"aead\":\"CHACHA20-POLY1305\""
#define SUITE_XWING "\"mode\":\"base\",\"suite\":\"647a-0001-0002\"," \
                    "\"kem\":\"X-Wing\",\"kdf\":\"HKDF-SHA256\"," \
                    "\"aead\":\"AES256-GCM\""

#define ENC_SEED 0x11
#define CT_SEED  0x22
#define PT_SEED  0x33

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

/* Standard base64 of n bytes (heap). */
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
    snprintf(buf, cap, "%s/hem-hpke-%s", g_dir, name);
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

/* One run's environment: a fake transport, a context, the captured
 * streams. */
typedef struct {
    ehem_transport *fake;
    ehem_ctx       *ctx;
    FILE           *out, *err;
} env_t;

static void env_open(env_t *e)
{
    ehem_options opts;
    g_now = EJWT_FX_NOW;
    ehem_auth_test_set_clock(test_now_fn);
    ehem_auth_test_set_kdf_iters(1000);
    e->fake = fake_transport_new();
    assert_non_null(e->fake);
    ehem_options_init(&opts);
    opts.transport = e->fake;
    e->ctx = NULL;
    assert_int_equal(ehem_ctx_create("https://hem.local", &opts, &e->ctx),
                     EHEM_OK);
    e->out = tmpfile();
    e->err = tmpfile();
    assert_non_null(e->out);
    assert_non_null(e->err);
}

/* env_open with a confirmation timeout: a --mobile run. */
static void env_open_mobile(env_t *e)
{
    ehem_options opts;
    g_now = EJWT_FX_NOW;
    ehem_auth_test_set_clock(test_now_fn);
    ehem_auth_test_set_kdf_iters(1000);
    e->fake = fake_transport_new();
    assert_non_null(e->fake);
    ehem_options_init(&opts);
    opts.transport = e->fake;
    opts.confirm_timeout_ms = 2000;
    e->ctx = NULL;
    assert_int_equal(ehem_ctx_create("https://hem.local", &opts, &e->ctx),
                     EHEM_OK);
    e->out = tmpfile();
    e->err = tmpfile();
    assert_non_null(e->out);
    assert_non_null(e->err);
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

static void push_seal_reply(env_t *e, const char *suite, size_t enc_len,
                            size_t ct_len)
{
    char *en = b64_fill(enc_len, ENC_SEED), *c = b64_fill(ct_len, CT_SEED);
    size_t cap = strlen(suite) + strlen(en) + strlen(c) + 64;
    char *r = malloc(cap);
    assert_non_null(r);
    snprintf(r, cap, "{%s,\"enc\":\"%s\",\"ct\":\"%s\"}", suite, en, c);
    push(e, 200, r);
    free(r);
    free(en);
    free(c);
}

/* An open reply whose plaintext is `pt` (n bytes). */
static void push_open_reply(env_t *e, const char *suite, const uint8_t *pt,
                            size_t n)
{
    char *p = b64_of(pt, n);
    size_t cap = strlen(suite) + strlen(p) + 32;
    char *r = malloc(cap);
    assert_non_null(r);
    snprintf(r, cap, "{%s,\"plaintext\":\"%s\"}", suite, p);
    push(e, 200, r);
    free(r);
    free(p);
}

/* One mobile bearer acquisition: broker session, device ext/request (the
 * push), broker event/new, event/check with the authreply, ext/token. */
#define B64_32 "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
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

/* The ext/request calls (pushes); every one names `a` (and `b`). */
static size_t pushes_naming(env_t *e, const char *a, const char *b)
{
    size_t i, n = 0, total = fake_transport_request_count(e->fake);
    for (i = 0; i < total; i++) {
        const fake_captured_request *r = fake_transport_request(e->fake, i);
        if (r != NULL && strcmp(r->path, "/api/auth/ext/request") == 0) {
            assert_non_null(r->body);
            assert_non_null(strstr((const char *)r->body, a));
            if (b != NULL) {
                assert_non_null(strstr((const char *)r->body, b));
            }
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

static char *err_text(env_t *e)
{
    return slurp(e->err, NULL);
}

/* The conformance write vector 0 (X25519, enc 32 B, ct 36 B) - read from
 * conformance/hpke-envelope.json. */
static char *conformance_write_text(size_t idx)
{
    FILE *f = fopen(HEM_CONFORMANCE_DIR "/hpke-envelope.json", "rb");
    char *doc, *out;
    size_t n;
    ehem_json *root;
    const char *text = NULL;
    assert_non_null(f);
    doc = slurp(f, &n);
    fclose(f);
    root = ehem_json_parse(doc, n);
    assert_non_null(root);
    assert_true(ehem_json_get_string(
        ehem_json_array_get(ehem_json_get(root, "write"), idx), "text", &text));
    out = malloc(strlen(text) + 1);
    assert_non_null(out);
    snprintf(out, strlen(text) + 1, "%s", text);
    ehem_json_free(root);
    free(doc);
    return out;
}

static void seal_defaults(hem_hpke_seal_opts *o, env_t *e)
{
    memset(o, 0, sizeof *o);
    o->passphrase = EJWT_FX_PASSPHRASE;
    o->out = e->out;
    o->err = e->err;
}

static void open_defaults(hem_hpke_open_opts *o, env_t *e)
{
    memset(o, 0, sizeof *o);
    o->passphrase = EJWT_FX_PASSPHRASE;
    o->kid = KID;
    o->out = e->out;
    o->err = e->err;
}

/* The 20-byte message every seal test sends (a NUL and a LF inside). */
static const uint8_t MSG[20] = { 'h', 'e', 'l', 'l', 'o', 0x00, 0x0a, 0xff,
                                 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12 };

/* --- hpke seal ----------------------------------------------------------- */

static void test_seal_kid_envelope(void **state)
{
    env_t e;
    hem_hpke_seal_opts o;
    char want[256], claim[256], *msg_b64 = b64_of(MSG, sizeof MSG);
    char *out, *expect = conformance_write_text(0);
    FILE *in = file_with(MSG, sizeof MSG);
    (void)state;

    env_open(&e);
    seal_defaults(&o, &e);
    o.kid = KID;
    o.in = in;
    push_login(&e);
    push_seal_reply(&e, SUITE_X25519, 32, sizeof MSG + 16);
    assert_int_equal(hem_hpke_seal_run(e.ctx, &o), HEM_HPKE_OK);
    assert_int_equal((int)fake_transport_request_count(e.fake), 3);
    snprintf(want, sizeof want, "{\"kid\":\"" KID "\",\"msg\":\"%s\"}",
             msg_b64);
    assert_string_equal(body_of(&e, 2, SEAL_PATH), want);
    /* REQ-TOOL-033: one login, the key's scope */
    assert_int_equal((int)count_token_posts(e.fake), 1);
    scope_claim_of(e.fake, 1, claim, sizeof claim);
    assert_string_equal(claim, "\"keymgmt:use:" KID "\"");
    /* REQ-TOOL-043: stdout is the conformance write vector, byte for byte */
    out = slurp(e.out, NULL);
    assert_string_equal(out, expect);
    free(out);
    env_close(&e);
    fclose(in);

    /* The same bytes from --in FILE: the same body. */
    {
        char path[300];
        path_in_dir("msg.bin", path, sizeof path);
        write_path(path, MSG, sizeof MSG);
        env_open(&e);
        seal_defaults(&o, &e);
        o.kid = KID;
        o.in_path = path;
        push_login(&e);
        push_seal_reply(&e, SUITE_X25519, 32, sizeof MSG + 16);
        assert_int_equal(hem_hpke_seal_run(e.ctx, &o), HEM_HPKE_OK);
        assert_string_equal(body_of(&e, 2, SEAL_PATH), want);
        env_close(&e);
        remove(path);
    }
    free(msg_b64);
    free(expect);
}

static void test_seal_members(void **state)
{
    env_t e;
    hem_hpke_seal_opts o;
    char want[512], claim[256], path[300];
    char *msg_b64 = b64_of(MSG, sizeof MSG);
    uint8_t pub[32];
    char *pub_b64;
    FILE *in;
    (void)state;

    /* --kdf / --aead / --info / --aad add their members. */
    in = file_with(MSG, sizeof MSG);
    env_open(&e);
    seal_defaults(&o, &e);
    o.kid = KID;
    o.kdf = "HKDF-SHA384";
    o.aead = "AES256-GCM";
    o.info = "text:app";       /* YXBw */
    o.aad = "hex:000102";      /* AAEC */
    o.in = in;
    push_login(&e);
    push_seal_reply(&e, SUITE_X25519, 32, sizeof MSG + 16);
    assert_int_equal(hem_hpke_seal_run(e.ctx, &o), HEM_HPKE_OK);
    snprintf(want, sizeof want,
             "{\"kid\":\"" KID "\",\"kdf\":\"HKDF-SHA384\",\"aead\":"
             "\"AES256-GCM\",\"info\":\"YXBw\",\"aad\":\"AAEC\",\"msg\":"
             "\"%s\"}", msg_b64);
    assert_string_equal(body_of(&e, 2, SEAL_PATH), want);
    env_close(&e);
    fclose(in);

    /* The X-Wing pair: {kid, ext_kid, msg}, ONE login for the set. */
    in = file_with(MSG, sizeof MSG);
    env_open(&e);
    seal_defaults(&o, &e);
    o.kid = KID;
    o.x25519_kid = KID2;
    o.in = in;
    push_login(&e);
    push_seal_reply(&e, SUITE_XWING, 1120, sizeof MSG + 16);
    assert_int_equal(hem_hpke_seal_run(e.ctx, &o), HEM_HPKE_OK);
    snprintf(want, sizeof want, "{\"kid\":\"" KID "\",\"ext_kid\":\"" KID2
             "\",\"msg\":\"%s\"}", msg_b64);
    assert_string_equal(body_of(&e, 2, SEAL_PATH), want);
    assert_int_equal((int)count_token_posts(e.fake), 1);
    scope_claim_of(e.fake, 1, claim, sizeof claim);
    assert_string_equal(claim, "[\"keymgmt:use:" KID "\",\"keymgmt:use:" KID2
                               "\"]");
    {
        char *out = slurp(e.out, NULL);
        assert_non_null(strstr(out, "suite: 647a-0001-0002\nkem: X-Wing\n"));
        free(out);
    }
    env_close(&e);
    fclose(in);

    /* --peer-pub F --kem DHKEM-X25519: {pubkey, kem, msg}; one
     * keymgmt:search login (any valid token). */
    fill(pub, sizeof pub, 0x55);
    pub_b64 = b64_of(pub, sizeof pub);
    path_in_dir("peer.pub", path, sizeof path);
    write_path(path, pub, sizeof pub);
    in = file_with(MSG, sizeof MSG);
    env_open(&e);
    seal_defaults(&o, &e);
    o.peer_pub = path;
    o.kem = "DHKEM-X25519";
    o.in = in;
    push_login(&e);
    push_seal_reply(&e, SUITE_X25519, 32, sizeof MSG + 16);
    assert_int_equal(hem_hpke_seal_run(e.ctx, &o), HEM_HPKE_OK);
    snprintf(want, sizeof want, "{\"pubkey\":\"%s\",\"kem\":\"DHKEM-X25519\","
             "\"msg\":\"%s\"}", pub_b64, msg_b64);
    assert_string_equal(body_of(&e, 2, SEAL_PATH), want);
    assert_int_equal((int)count_token_posts(e.fake), 1);
    scope_claim_of(e.fake, 1, claim, sizeof claim);
    assert_string_equal(claim, "\"keymgmt:search\"");
    env_close(&e);
    fclose(in);
    remove(path);
    free(pub_b64);
    free(msg_b64);
}

static void test_seal_raw_outputs(void **state)
{
    env_t e;
    hem_hpke_seal_opts o;
    char enc_path[300], ct_path[300], out_path[300];
    uint8_t want_enc[32], want_ct[36];
    uint8_t *got;
    size_t n;
    char *s;
    FILE *in = file_with(MSG, sizeof MSG);
    (void)state;

    fill(want_enc, sizeof want_enc, ENC_SEED);
    fill(want_ct, sizeof want_ct, CT_SEED);
    path_in_dir("enc.bin", enc_path, sizeof enc_path);
    path_in_dir("ct.bin", ct_path, sizeof ct_path);
    write_path(ct_path, "old contents that get overwritten", 33);
    env_open(&e);
    seal_defaults(&o, &e);
    o.kid = KID;
    o.in = in;
    o.enc_out = enc_path;
    o.ct_out = ct_path;
    push_login(&e);
    push_seal_reply(&e, SUITE_X25519, 32, sizeof MSG + 16);
    assert_int_equal(hem_hpke_seal_run(e.ctx, &o), HEM_HPKE_OK);
    s = slurp(e.out, &n);
    assert_int_equal((int)n, 0);                /* stdout empty */
    free(s);
    s = err_text(&e);
    assert_non_null(strstr(s, "note: suite 0020-0001-0003 (DHKEM-X25519, "
                              "HKDF-SHA256, CHACHA20-POLY1305)"));
    free(s);
    got = read_path(enc_path, &n);
    assert_int_equal((int)n, 32);
    assert_memory_equal(got, want_enc, 32);
    free(got);
    got = read_path(ct_path, &n);
    assert_int_equal((int)n, 36);
    assert_memory_equal(got, want_ct, 36);
    free(got);
    env_close(&e);
    fclose(in);
    remove(enc_path);
    remove(ct_path);

    /* --out FILE: the envelope there, stdout empty. */
    in = file_with(MSG, sizeof MSG);
    path_in_dir("sealed.txt", out_path, sizeof out_path);
    env_open(&e);
    seal_defaults(&o, &e);
    o.kid = KID;
    o.in = in;
    o.out_path = out_path;
    push_login(&e);
    push_seal_reply(&e, SUITE_X25519, 32, sizeof MSG + 16);
    assert_int_equal(hem_hpke_seal_run(e.ctx, &o), HEM_HPKE_OK);
    s = slurp(e.out, &n);
    assert_int_equal((int)n, 0);
    free(s);
    got = read_path(out_path, &n);
    {
        char *expect = conformance_write_text(0);
        assert_int_equal(n, strlen(expect));
        assert_memory_equal(got, expect, n);
        free(expect);
    }
    free(got);
    env_close(&e);
    fclose(in);
    remove(out_path);
}

/* One usage case: exit 2, zero requests. */
static void seal_usage(const hem_hpke_seal_opts *tmpl, const void *msg,
                       size_t msg_len, const char *needle)
{
    env_t e;
    hem_hpke_seal_opts o = *tmpl;
    FILE *in = file_with(msg, msg_len);
    char *err;
    env_open(&e);
    o.passphrase = EJWT_FX_PASSPHRASE;
    o.out = e.out;
    o.err = e.err;
    o.in = in;
    o.check_firmware = true;   /* the local checks come before it too */
    assert_int_equal(hem_hpke_seal_run(e.ctx, &o), HEM_HPKE_USAGE);
    assert_int_equal((int)fake_transport_request_count(e.fake), 0);
    err = err_text(&e);
    if (needle != NULL && strstr(err, needle) == NULL) {
        fail_msg("usage message '%s' lacks '%s'", err, needle);
    }
    free(err);
    env_close(&e);
    fclose(in);
}

static void test_seal_usage(void **state)
{
    hem_hpke_seal_opts t;
    static uint8_t big[EHEM_HPKE_MSG_MAX + 1];
    static uint8_t blob[300];
    char pub_path[300], info_path[300], aad_path[300], spec[320], spec2[320];
    uint8_t pub31[31];
    (void)state;

    path_in_dir("pub31.bin", pub_path, sizeof pub_path);
    fill(pub31, sizeof pub31, 1);
    write_path(pub_path, pub31, sizeof pub31);

#define RESET() memset(&t, 0, sizeof t)
    RESET();                                    /* no recipient */
    seal_usage(&t, MSG, sizeof MSG, "needs a recipient");
    RESET(); t.kid = KID; t.peer_pub = pub_path; t.kem = "DHKEM-X25519";
    seal_usage(&t, MSG, sizeof MSG, "ONE recipient");
    RESET(); t.kid = KID; t.kem = "DHKEM-X25519";
    seal_usage(&t, MSG, sizeof MSG, "--kem");
    RESET(); t.peer_pub = pub_path;
    seal_usage(&t, MSG, sizeof MSG, "needs --kem");
    RESET(); t.peer_pub = pub_path; t.kem = "DHKEM-X25519"; t.x25519_kid = KID2;
    seal_usage(&t, MSG, sizeof MSG, "give KID too");
    RESET(); t.peer_pub = pub_path; t.kem = "DHKEM-X25519";   /* 31 bytes */
    seal_usage(&t, MSG, sizeof MSG, "is not a DHKEM-X25519 public key");
    RESET(); t.kid = "09bd0958";                /* malformed KID */
    seal_usage(&t, MSG, sizeof MSG, "32 hex");
    RESET(); t.kid = KID; t.x25519_kid = "09BD0958E1499ECFD51EA62A3F49A84C";
    seal_usage(&t, MSG, sizeof MSG, "same key");
    RESET(); t.kid = KID;                       /* empty message */
    seal_usage(&t, MSG, 0, "empty message");
    RESET(); t.kid = KID;                       /* 2049 bytes */
    seal_usage(&t, big, sizeof big, "2048");
    RESET(); t.kid = KID; t.in_path = "/nonexistent/hem-tool/msg";
    seal_usage(&t, MSG, sizeof MSG, "cannot read");
    RESET(); t.kid = KID; t.out_path = "x"; t.enc_out = "e"; t.ct_out = "c";
    seal_usage(&t, MSG, sizeof MSG, "not both");
    RESET(); t.kid = KID; t.enc_out = "e";
    seal_usage(&t, MSG, sizeof MSG, "go together");
    RESET(); t.kid = KID; t.ct_out = "c";
    seal_usage(&t, MSG, sizeof MSG, "go together");
    /* One file for both raw values: the ct would replace the enc. */
    RESET(); t.kid = KID; t.enc_out = "same.bin"; t.ct_out = "same.bin";
    seal_usage(&t, MSG, sizeof MSG, "name the same file");
    RESET(); t.kid = KID; t.kdf = "";
    seal_usage(&t, MSG, sizeof MSG, "--kdf");
    RESET(); t.kid = KID; t.info = "hex:0";     /* REQ-TOOL-040 */
    seal_usage(&t, MSG, sizeof MSG, "--info");
    RESET(); t.kid = KID; t.aad = "app";        /* unprefixed */
    seal_usage(&t, MSG, sizeof MSG, "text:app");
    RESET(); t.kid = KID; t.out_path = "/nonexistent/hem-tool/out";
    seal_usage(&t, MSG, sizeof MSG, "cannot be created");
    /* info 129 / aad 257 by file: (read no further than cap + 1) */
    fill(blob, sizeof blob, 3);
    path_in_dir("info129.bin", info_path, sizeof info_path);
    write_path(info_path, blob, 129);
    path_in_dir("aad257.bin", aad_path, sizeof aad_path);
    write_path(aad_path, blob, 257);
    snprintf(spec, sizeof spec, "file:%s", info_path);
    RESET(); t.kid = KID; t.info = spec;
    seal_usage(&t, MSG, sizeof MSG, "longer than 128");
    snprintf(spec2, sizeof spec2, "file:%s", aad_path);
    RESET(); t.kid = KID; t.aad = spec2;
    seal_usage(&t, MSG, sizeof MSG, "longer than 256");
#ifndef _WIN32
    {
        /* A dangling symbolic link as --out: refused, the link kept, its
         * target not created (the path probe touches nothing). */
        char link_path[300], target[300];
        struct stat st;
        path_in_dir("dangling-link", link_path, sizeof link_path);
        path_in_dir("dangling-target", target, sizeof target);
        remove(link_path);
        remove(target);
        assert_int_equal(symlink(target, link_path), 0);
        RESET(); t.kid = KID; t.out_path = link_path;
        seal_usage(&t, MSG, sizeof MSG, "symbolic link to a missing file");
        assert_int_equal(lstat(link_path, &st), 0);
        assert_true(S_ISLNK(st.st_mode));
        assert_int_not_equal(stat(target, &st), 0);
        remove(link_path);
    }
#endif
#undef RESET
    remove(pub_path);
    remove(info_path);
    remove(aad_path);
}

/* The boundaries are sent: msg 2048, info 128, aad 256. */
static void test_seal_boundaries(void **state)
{
    env_t e;
    hem_hpke_seal_opts o;
    static uint8_t msg[EHEM_HPKE_MSG_MAX];
    static uint8_t blob[256];
    char info_path[300], aad_path[300], ispec[320], aspec[320];
    FILE *in;
    (void)state;

    fill(msg, sizeof msg, 9);
    fill(blob, sizeof blob, 4);
    path_in_dir("info128.bin", info_path, sizeof info_path);
    write_path(info_path, blob, 128);
    path_in_dir("aad256.bin", aad_path, sizeof aad_path);
    write_path(aad_path, blob, 256);
    snprintf(ispec, sizeof ispec, "file:%s", info_path);
    snprintf(aspec, sizeof aspec, "file:%s", aad_path);
    in = file_with(msg, sizeof msg);
    env_open(&e);
    seal_defaults(&o, &e);
    o.kid = KID;
    o.info = ispec;
    o.aad = aspec;
    o.in = in;
    push_login(&e);
    push_seal_reply(&e, SUITE_X25519, 32, sizeof msg + 16);
    assert_int_equal(hem_hpke_seal_run(e.ctx, &o), HEM_HPKE_OK);
    {
        const char *b = body_of(&e, 2, SEAL_PATH);
        char *i64 = b64_of(blob, 128), *a64 = b64_of(blob, 256);
        assert_non_null(strstr(b, i64));
        assert_non_null(strstr(b, a64));
        free(i64);
        free(a64);
    }
    env_close(&e);
    fclose(in);
    remove(info_path);
    remove(aad_path);
}

/* One device status on the seal: the exit code and stderr. */
static int seal_status(long status, const char *get_reply, char **err)
{
    env_t e;
    hem_hpke_seal_opts o;
    FILE *in = file_with(MSG, sizeof MSG);
    int ret;
    env_open(&e);
    seal_defaults(&o, &e);
    o.kid = KID;
    o.in = in;
    push_login(&e);
    push(&e, status, "{}");
    if (get_reply != NULL) {
        push(&e, 200, get_reply);      /* the 403 diagnostic get */
    }
    ret = hem_hpke_seal_run(e.ctx, &o);
    *err = err_text(&e);
    if (get_reply != NULL) {
        /* served by the token the seal held: no second login */
        assert_int_equal((int)count_token_posts(e.fake), 1);
        assert_int_equal((int)fake_transport_request_count(e.fake), 4);
    }
    {
        char *out = slurp(e.out, NULL);
        assert_string_equal(out, "");
        free(out);
    }
    env_close(&e);
    fclose(in);
    return ret;
}

static void test_seal_device_statuses(void **state)
{
    char *err;
    (void)state;

    assert_int_equal(seal_status(400, NULL, &err), HEM_HPKE_RUNTIME);
    assert_non_null(strstr(err, "HTTP 400"));
    free(err);
    assert_int_equal(seal_status(403,
                     "{\"created\":1700000000,\"type\":"
                     "\"ATT,PKEY,ECDH,CURVE25519\",\"label\":\"EHEMTEST x\","
                     "\"pubkey\":\"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\"}",
                     &err), HEM_HPKE_RUNTIME);
    assert_non_null(strstr(err, "lacks mode HPKE"));
    free(err);
    /* a type that is no HPKE KEM (the virtual HEM's 403) */
    assert_int_equal(seal_status(403,
                     "{\"created\":1700000000,\"type\":"
                     "\"ATT,PKEY,ExDSA,ED25519\",\"label\":\"EHEMTEST e\","
                     "\"pubkey\":\"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\"}",
                     &err), HEM_HPKE_RUNTIME);
    assert_non_null(strstr(err, "is no HPKE KEM"));
    free(err);
    assert_int_equal(seal_status(404, NULL, &err), HEM_HPKE_RUNTIME);
    assert_non_null(strstr(err, "key not found: " KID));
    free(err);
    assert_int_equal(seal_status(406, NULL, &err), HEM_HPKE_RUNTIME);
    free(err);
    assert_int_equal(seal_status(409, NULL, &err), HEM_TOOL_EXIT_STATE);
    assert_non_null(strstr(err, "hem-tool status"));
    free(err);
}

/* REQ-TOOL-031: with the firmware check on, the version read is the first
 * request - after every local check; a 1.2.x device ends the run with 15. */
static void test_seal_firmware_check(void **state)
{
    env_t e;
    hem_hpke_seal_opts o;
    FILE *in = file_with(MSG, sizeof MSG);
    (void)state;

    env_open(&e);
    seal_defaults(&o, &e);
    o.kid = KID;
    o.in = in;
    o.check_firmware = true;
    push(&e, 200, "{\"hwv\":\"PPA rev 2.2\",\"fwv\":\"Encedo nGINE FW v1.3.1\","
                  "\"blv\":\"Encedo nGINE BL v1.1.0\"}");
    push_login(&e);
    push_seal_reply(&e, SUITE_X25519, 32, sizeof MSG + 16);
    assert_int_equal(hem_hpke_seal_run(e.ctx, &o), HEM_HPKE_OK);
    assert_string_equal(fake_transport_request(e.fake, 0)->path,
                        "/api/system/version");
    env_close(&e);
    fclose(in);

    in = file_with(MSG, sizeof MSG);
    env_open(&e);
    seal_defaults(&o, &e);
    o.kid = KID;
    o.in = in;
    o.check_firmware = true;
    push(&e, 200, "{\"hwv\":\"PPA rev 2.2\",\"fwv\":\"Encedo nGINE FW v1.2.2\","
                  "\"blv\":\"Encedo nGINE BL v1.1.0\"}");
    assert_int_equal(hem_hpke_seal_run(e.ctx, &o), HEM_TOOL_EXIT_FIRMWARE);
    assert_int_equal((int)fake_transport_request_count(e.fake), 1);
    env_close(&e);
    fclose(in);
}

/* REQ-TOOL-041 / 042: --mobile costs exactly one confirmation - seal to
 * KID, to the X-Wing pair and to --peer-pub (keymgmt:search); open with KID
 * and with the pair. */
static void test_hpke_mobile_one_push(void **state)
{
    env_t e;
    hem_hpke_seal_opts s;
    hem_hpke_open_opts o;
    char pub_path[300], enc_path[300], ct_path[300];
    uint8_t pub[32], enc[32], ct[sizeof MSG + 16];
    FILE *in;
    int k;
    (void)state;

    for (k = 0; k < 3; k++) {
        in = file_with(MSG, sizeof MSG);
        env_open_mobile(&e);
        seal_defaults(&s, &e);
        s.passphrase = NULL;
        s.mobile = true;
        s.in = in;
        if (k == 0) {
            s.kid = KID;
        } else if (k == 1) {
            s.kid = KID;
            s.x25519_kid = KID2;
        } else {
            path_in_dir("mobile-pub.bin", pub_path, sizeof pub_path);
            fill(pub, sizeof pub, 7);
            write_path(pub_path, pub, sizeof pub);
            s.peer_pub = pub_path;
            s.kem = "DHKEM-X25519";
        }
        push_mobile_acquisition(&e);
        if (k == 1) {
            push_seal_reply(&e, SUITE_XWING, 1120, sizeof MSG + 16);
        } else {
            push_seal_reply(&e, SUITE_X25519, 32, sizeof MSG + 16);
        }
        assert_int_equal(hem_hpke_seal_run(e.ctx, &s), HEM_HPKE_OK);
        if (k == 0) {
            assert_int_equal((int)pushes_naming(&e, "keymgmt:use:" KID,
                                                NULL), 1);
        } else if (k == 1) {
            assert_int_equal((int)pushes_naming(&e, "keymgmt:use:" KID,
                                                "keymgmt:use:" KID2), 1);
        } else {
            assert_int_equal((int)pushes_naming(&e, "keymgmt:search", NULL),
                             1);
            remove(pub_path);
        }
        env_close(&e);
        fclose(in);
    }

    path_in_dir("mobile-enc.raw", enc_path, sizeof enc_path);
    path_in_dir("mobile-ct.raw", ct_path, sizeof ct_path);
    fill(enc, sizeof enc, ENC_SEED);
    fill(ct, sizeof ct, CT_SEED);
    write_path(enc_path, enc, sizeof enc);
    write_path(ct_path, ct, sizeof ct);
    for (k = 0; k < 2; k++) {
        env_open_mobile(&e);
        open_defaults(&o, &e);
        o.passphrase = NULL;
        o.mobile = true;
        o.enc_path = enc_path;
        o.ct_path = ct_path;
        o.kdf = "HKDF-SHA256";
        o.aead = "CHACHA20-POLY1305";
        if (k == 1) {
            o.x25519_kid = KID2;
        }
        push_mobile_acquisition(&e);
        push_open_reply(&e, SUITE_X25519, MSG, sizeof MSG);
        assert_int_equal(hem_hpke_open_run(e.ctx, &o), HEM_HPKE_OK);
        assert_int_equal((int)pushes_naming(&e, "keymgmt:use:" KID,
                                            k == 1 ? "keymgmt:use:" KID2
                                                   : NULL), 1);
        env_close(&e);
    }
    remove(enc_path);
    remove(ct_path);
}

/* --- hpke open ----------------------------------------------------------- */

static void test_open_envelope(void **state)
{
    env_t e;
    hem_hpke_open_opts o;
    char *env_text = conformance_write_text(0);
    char *enc64 = b64_fill(32, ENC_SEED), *ct64 = b64_fill(36, CT_SEED);
    char want[512], path[300], *out;
    size_t n;
    FILE *in;
    (void)state;

    /* From stdin: {kid, kdf, aead, enc, ct}; stdout = the plaintext bytes. */
    in = file_with(env_text, strlen(env_text));
    env_open(&e);
    open_defaults(&o, &e);
    o.in = in;
    push_login(&e);
    push_open_reply(&e, SUITE_X25519, MSG, sizeof MSG);
    assert_int_equal(hem_hpke_open_run(e.ctx, &o), HEM_HPKE_OK);
    snprintf(want, sizeof want, "{\"kid\":\"" KID "\",\"kdf\":\"HKDF-SHA256\","
             "\"aead\":\"CHACHA20-POLY1305\",\"enc\":\"%s\",\"ct\":\"%s\"}",
             enc64, ct64);
    assert_string_equal(body_of(&e, 2, OPEN_PATH), want);
    out = slurp(e.out, &n);
    assert_int_equal((int)n, (int)sizeof MSG);
    assert_memory_equal(out, MSG, sizeof MSG);       /* NUL and LF included */
    free(out);
    out = err_text(&e);
    assert_null(strstr(out, "warning:"));            /* not a terminal */
    free(out);
    env_close(&e);
    fclose(in);

    /* From --in FILE, with the pair, --info and --aad: the same values plus
     * ext_kid / info / aad. */
    path_in_dir("sealed.txt", path, sizeof path);
    write_path(path, env_text, strlen(env_text));
    env_open(&e);
    open_defaults(&o, &e);
    o.in_path = path;
    o.x25519_kid = KID2;
    o.info = "text:app";
    o.aad = "b64:AAE=";
    push_login(&e);
    push_open_reply(&e, SUITE_X25519, MSG, sizeof MSG);
    assert_int_equal(hem_hpke_open_run(e.ctx, &o), HEM_HPKE_OK);
    snprintf(want, sizeof want, "{\"kid\":\"" KID "\",\"ext_kid\":\"" KID2
             "\",\"kdf\":\"HKDF-SHA256\",\"aead\":\"CHACHA20-POLY1305\","
             "\"info\":\"YXBw\",\"aad\":\"AAE=\",\"enc\":\"%s\",\"ct\":"
             "\"%s\"}", enc64, ct64);
    assert_string_equal(body_of(&e, 2, OPEN_PATH), want);
    assert_int_equal((int)count_token_posts(e.fake), 1);
    env_close(&e);
    remove(path);
    free(env_text);
    free(enc64);
    free(ct64);
}

static void test_open_raw_inputs(void **state)
{
    env_t e;
    hem_hpke_open_opts o;
    char enc_path[300], ct_path[300], want[8192];
    static uint8_t enc[EHEM_HPKE_ENC_MAX], ct[EHEM_HPKE_CT_MAX];
    static const size_t sizes[][2] = { { 1, 17 }, { 1568, 2064 }, { 32, 36 } };
    size_t i;
    (void)state;

    fill(enc, sizeof enc, ENC_SEED);
    fill(ct, sizeof ct, CT_SEED);
    path_in_dir("enc.raw", enc_path, sizeof enc_path);
    path_in_dir("ct.raw", ct_path, sizeof ct_path);
    for (i = 0; i < sizeof sizes / sizeof sizes[0]; i++) {
        char *e64 = b64_of(enc, sizes[i][0]), *c64 = b64_of(ct, sizes[i][1]);
        uint8_t pt[2048];
        fill(pt, sizes[i][1] - 16, PT_SEED);
        write_path(enc_path, enc, sizes[i][0]);
        write_path(ct_path, ct, sizes[i][1]);
        env_open(&e);
        open_defaults(&o, &e);
        o.enc_path = enc_path;
        o.ct_path = ct_path;
        if (i == 2) {
            o.kdf = "HKDF-SHA256";
            o.aead = "AES128-GCM";
        }
        push_login(&e);
        push_open_reply(&e, SUITE_X25519, pt, sizes[i][1] - 16);
        assert_int_equal(hem_hpke_open_run(e.ctx, &o), HEM_HPKE_OK);
        if (i == 2) {
            snprintf(want, sizeof want, "{\"kid\":\"" KID "\",\"kdf\":"
                     "\"HKDF-SHA256\",\"aead\":\"AES128-GCM\",\"enc\":\"%s\","
                     "\"ct\":\"%s\"}", e64, c64);
        } else {
            snprintf(want, sizeof want, "{\"kid\":\"" KID "\",\"enc\":\"%s\","
                     "\"ct\":\"%s\"}", e64, c64);
        }
        assert_string_equal(body_of(&e, 2, OPEN_PATH), want);
        env_close(&e);
        free(e64);
        free(c64);
    }
    remove(enc_path);
    remove(ct_path);
}

static void open_usage(hem_hpke_open_opts *t, const char *in_text,
                       size_t in_len, const char *needle)
{
    env_t e;
    FILE *in = file_with(in_text, in_len);
    char *err;
    env_open(&e);
    t->passphrase = EJWT_FX_PASSPHRASE;
    t->out = e.out;
    t->err = e.err;
    t->in = in;
    t->check_firmware = true;
    assert_int_equal(hem_hpke_open_run(e.ctx, t), HEM_HPKE_USAGE);
    assert_int_equal((int)fake_transport_request_count(e.fake), 0);
    err = err_text(&e);
    if (needle != NULL && strstr(err, needle) == NULL) {
        fail_msg("usage message '%s' lacks '%s'", err, needle);
    }
    free(err);
    env_close(&e);
    fclose(in);
}

static void test_open_usage(void **state)
{
    hem_hpke_open_opts t;
    char *good = conformance_write_text(0);
    char enc_path[300], ct_path[300], big_path[300], ex_path[300];
    static uint8_t blob[2100];
    char *bad;
    (void)state;

    fill(blob, sizeof blob, 5);
    path_in_dir("e1569", big_path, sizeof big_path);
    write_path(big_path, blob, 1569);
    path_in_dir("e32", enc_path, sizeof enc_path);
    write_path(enc_path, blob, 32);
    path_in_dir("c16", ct_path, sizeof ct_path);
    write_path(ct_path, blob, 16);
    path_in_dir("exists.out", ex_path, sizeof ex_path);
    write_path(ex_path, "keep", 4);

#define RESET() memset(&t, 0, sizeof t); t.kid = KID
    RESET(); t.kid = NULL;
    open_usage(&t, good, strlen(good), "needs KID");
    RESET(); t.enc_path = enc_path;                 /* only --enc */
    open_usage(&t, good, strlen(good), "go together");
    RESET(); t.enc_path = enc_path; t.ct_path = ct_path; t.in_path = "x";
    open_usage(&t, good, strlen(good), "not both");
    RESET(); t.kdf = "HKDF-SHA256";                 /* beside an envelope */
    open_usage(&t, good, strlen(good), "envelope names its own");
    RESET(); t.enc_path = big_path; t.ct_path = ct_path;   /* enc 1569 */
    open_usage(&t, good, strlen(good), "1..1568");
    RESET(); t.enc_path = enc_path; t.ct_path = ct_path;   /* ct 16 */
    open_usage(&t, good, strlen(good), "17..2064");
    write_path(ct_path, blob, 2065);                        /* ct 2065 */
    RESET(); t.enc_path = enc_path; t.ct_path = ct_path;
    open_usage(&t, good, strlen(good), "17..2064");
    write_path(enc_path, blob, 0);                          /* enc 0 */
    RESET(); t.enc_path = enc_path; t.ct_path = ct_path;
    open_usage(&t, good, strlen(good), "1..1568");
    RESET(); t.out_path = ex_path;                  /* an existing --out */
    open_usage(&t, good, strlen(good), "new file only");
    RESET(); t.info = "abc";                        /* unprefixed BYTES */
    open_usage(&t, good, strlen(good), "text:abc");
    RESET(); t.x25519_kid = KID;
    open_usage(&t, good, strlen(good), "same key");
    /* a malformed envelope (REQ-TOOL-043): refused before any request */
    bad = malloc(strlen(good) + 16);
    assert_non_null(bad);
    snprintf(bad, strlen(good) + 16, "%sinfo: AAE=\n", good);
    RESET();
    open_usage(&t, bad, strlen(bad), "the envelope is refused");
    RESET();
    open_usage(&t, "format: hem-tool-hpke-v2\n", 25, "the envelope is refused");
    RESET();
    open_usage(&t, "", 0, "the envelope is refused");
#undef RESET
    free(bad);
    free(good);
    {
        /* the existing file is unchanged */
        size_t n;
        uint8_t *b = read_path(ex_path, &n);
        assert_int_equal((int)n, 4);
        assert_memory_equal(b, "keep", 4);
        free(b);
    }
    remove(enc_path);
    remove(ct_path);
    remove(big_path);
    remove(ex_path);
}

static int open_status(long status, const char *get_reply, char **err)
{
    env_t e;
    hem_hpke_open_opts o;
    char *good = conformance_write_text(0);
    FILE *in = file_with(good, strlen(good));
    int ret;
    env_open(&e);
    open_defaults(&o, &e);
    o.in = in;
    push_login(&e);
    push(&e, status, "{}");
    if (get_reply != NULL) {
        push(&e, 200, get_reply);
    }
    ret = hem_hpke_open_run(e.ctx, &o);
    *err = err_text(&e);
    {
        char *out = slurp(e.out, NULL);
        assert_string_equal(out, "");
        free(out);
    }
    env_close(&e);
    fclose(in);
    free(good);
    return ret;
}

static void test_open_device_statuses(void **state)
{
    char *err;
    (void)state;

    assert_int_equal(open_status(406, NULL, &err), HEM_HPKE_OPEN_NOT_OPENED);
    assert_non_null(strstr(err, "did not open"));
    assert_non_null(strstr(err, "info, aad"));
    free(err);
    assert_int_equal(open_status(400, NULL, &err), HEM_HPKE_RUNTIME);
    assert_non_null(strstr(err, "HTTP 400"));
    free(err);
    assert_int_equal(open_status(403,
                     "{\"created\":1700000000,\"type\":"
                     "\"ATT,PKEY,ECDH,CURVE25519\",\"label\":\"EHEMTEST x\"}",
                     &err), HEM_HPKE_RUNTIME);
    assert_non_null(strstr(err, "HPKE"));
    free(err);
    assert_int_equal(open_status(404, NULL, &err), HEM_HPKE_RUNTIME);
    assert_non_null(strstr(err, "key not found: " KID));
    free(err);
    assert_int_equal(open_status(409, NULL, &err), HEM_TOOL_EXIT_STATE);
    free(err);
    assert_int_equal(open_status(500, NULL, &err), HEM_HPKE_RUNTIME);
    free(err);
}

static int tty_yes(FILE *f) { (void)f; return 1; }

/* REQ-TOOL-038: --out is a new 0600 file, stdout stays empty; on a terminal
 * one warning comes first; no stderr line carries the plaintext. */
static void test_open_secret_output(void **state)
{
    env_t e;
    hem_hpke_open_opts o;
    char *good = conformance_write_text(0);
    char path[300], *s;
    uint8_t *got;
    size_t n;
    FILE *in;
    (void)state;

    path_in_dir("plain.out", path, sizeof path);
    remove(path);
    in = file_with(good, strlen(good));
    env_open(&e);
    open_defaults(&o, &e);
    o.in = in;
    o.out_path = path;
    push_login(&e);
    push_open_reply(&e, SUITE_X25519, MSG, sizeof MSG);
#ifndef _WIN32
    {
        mode_t old = umask(0);
        assert_int_equal(hem_hpke_open_run(e.ctx, &o), HEM_HPKE_OK);
        umask(old);
    }
    {
        struct stat st;
        assert_int_equal(stat(path, &st), 0);
        assert_int_equal((int)(st.st_mode & 0777), 0600);
    }
#else
    assert_int_equal(hem_hpke_open_run(e.ctx, &o), HEM_HPKE_OK);
#endif
    s = slurp(e.out, &n);
    assert_int_equal((int)n, 0);
    free(s);
    got = read_path(path, &n);
    assert_int_equal((int)n, (int)sizeof MSG);
    assert_memory_equal(got, MSG, sizeof MSG);
    free(got);
    env_close(&e);
    fclose(in);
    remove(path);

    /* stdout a terminal: exactly one warning line first. */
    in = file_with(good, strlen(good));
    env_open(&e);
    open_defaults(&o, &e);
    o.in = in;
    push_login(&e);
    push_open_reply(&e, SUITE_X25519, MSG, sizeof MSG);
    hem_secret_set_tty_hook(tty_yes);
    assert_int_equal(hem_hpke_open_run(e.ctx, &o), HEM_HPKE_OK);
    hem_secret_set_tty_hook(NULL);
    s = err_text(&e);
    assert_non_null(strstr(s, "warning: the plaintext is secret key material"));
    assert_null(strstr(strstr(s, "warning:") + 1, "warning:"));
    assert_null(strstr(s, "hello"));
    free(s);
    env_close(&e);
    fclose(in);
    free(good);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_seal_kid_envelope),
        cmocka_unit_test(test_seal_members),
        cmocka_unit_test(test_seal_raw_outputs),
        cmocka_unit_test(test_seal_usage),
        cmocka_unit_test(test_seal_boundaries),
        cmocka_unit_test(test_seal_device_statuses),
        cmocka_unit_test(test_seal_firmware_check),
        cmocka_unit_test(test_hpke_mobile_one_push),
        cmocka_unit_test(test_open_envelope),
        cmocka_unit_test(test_open_raw_inputs),
        cmocka_unit_test(test_open_usage),
        cmocka_unit_test(test_open_device_statuses),
        cmocka_unit_test(test_open_secret_output),
    };
    const char *tmp = getenv("TMPDIR");
    snprintf(g_dir, sizeof g_dir, "%s", (tmp != NULL && tmp[0] != '\0')
                                            ? tmp : ".");
    return cmocka_run_group_tests(tests, NULL, NULL);
}
