/*
 * test_verify_tool.c — hem-tool `verify KID` (hem-tool-core verify_cmd.c)
 * driven offline through the fake transport, with the firmware 1.3.x
 * replies shaped as the SDK's tests/unit/test_verify.c (`{"verified":true}`
 * VERIFIED_TRUE, its `false` and no-boolean cases) and the key records of
 * test_keymgmt.c's / test_sign_tool.c's get fixtures.
 *
 * verifies: REQ-TOOL-055 (a P-256 DER signature from b64: -> one get, then
 *           exactly {kid, msg, sign: <64-byte r || s>, alg:
 *           "SHA256WithECDSA"}; the same signature as --p1363 file: sends
 *           the same body; --alg with --p1363 needs no get; an r of 31 bytes
 *           is left-padded; raw -> DER -> raw round trips; {"verified":false}
 *           -> 3 and `signature: NOT valid`; a 200 without the boolean -> 1;
 *           a 33-byte r for P-256 -> 3 with no verify request; Ed25519 and
 *           ML-DSA (HashML-DSA-SHA256, a 32-byte input) bodies; every usage
 *           case -> 2 with zero requests, --p1363 / a bad DER on a key type
 *           after the get with no verify request; 400 -> 1 with the hint,
 *           404 -> 1 naming the KID, 409 -> 16; one login for the get and
 *           the verify; sign then verify through one fake device sends the
 *           device's r || s byte for byte),
 *           REQ-TOOL-037 (a device 400 is exit 1, not 2),
 *           REQ-TOOL-040 (--sig unprefixed refused naming the three forms)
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
#include "ehem/crypto.h"
#include "proto_auth.h"
#include "ejwt.h"
#include "transport.h"
#include "fake_transport.h"
#include "fixtures/ejwt_login_vector.h"
#include "scope_claim.h"
#include "tool_run.h"

#include "sign.h"
#include "tool_auth.h"
#include "verify_cmd.h"

#define KID "09bd0958e1499ecfd51ea62a3f49a84c"
#define VERIFY_PATH "/api/crypto/exdsa/verify"
#define MLDSA_VERIFY_PATH "/api/crypto/pqc/mldsa/verify"

/* The raw P-256 r || s of test_sign_tool.c (r = 0x80 0x01..0x1f, s = 0x00
 * 0x00 0x7f 0x20..0x3c) and its DER. */
#define P256_RAW_B64 "gAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8AAH8gISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PA=="
#define P256_DER_B64 "MEMCIQCAAQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHwIefyAhIiMkJSYnKCkqKywtLi8wMTIzNDU2Nzg5Ojs8"
#define ED_SIG_B64 "QEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaW1xdXl9gYWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXp7fH1+fw=="

static const char GET_P256[] =
    "{\"created\":1,\"type\":\"ATT,PKEY,ECDH,ExDSA,SECP256R1\","
    "\"label\":\"p\",\"updated\":1,"
    "\"pubkey\":\"AgECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8g\"}";
static const char GET_ED25519[] =
    "{\"created\":1,\"type\":\"ATT,PKEY,ExDSA,ED25519\",\"label\":\"k\","
    "\"updated\":1,\"pubkey\":\"" ED_SIG_B64 "\"}";
static const char VERIFIED_TRUE[] = "{\"verified\":true}";
static const char VERIFIED_FALSE[] = "{\"verified\":false}";

static const uint8_t MSG3[3] = { 1, 2, 3 };       /* b64 "AQID" */

static char g_dir[256];
static int g_ret;              /* the exit code of the last run() */

static const char *tmp_path(const char *name, char *buf, size_t cap)
{
    snprintf(buf, cap, "%s/hem-verify-%s", g_dir, name);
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

static size_t b64_decode(const char *b64, uint8_t *out, size_t cap)
{
    size_t n = ehem_b64_std_decode(b64, strlen(b64), out, cap);
    assert_int_not_equal(n, (size_t)-1);
    return n;
}

static char *b64_of(const uint8_t *p, size_t n)
{
    size_t cap = ehem_b64_std_encoded_len(n) + 1;
    char *s = malloc(cap);
    assert_non_null(s);
    assert_int_not_equal(ehem_b64_std_encode(p, n, s, cap), (size_t)-1);
    return s;
}

/* Run `verify` with `o` against the scripted replies (after the login when
 * `login`), the message `msg` on stdin. */
static void run(tr_run *r, hem_verify_opts *o, int login,
                const tr_reply *replies, size_t n, const void *msg,
                size_t msg_len)
{
    tr_begin(r, login, replies, n, msg, msg_len);
    if (o->passphrase == NULL && !o->mobile) {
        o->passphrase = EJWT_FX_PASSPHRASE;
    }
    if (o->kid == NULL) {
        o->kid = KID;
    }
    o->out = r->out;
    o->err = r->err;
    o->in = r->in;
    g_ret = hem_verify_run(r->ctx, o);
    tr_end(r);
}

static void test_verify_p256_forms(void **state)
{
    tr_run r;
    hem_verify_opts o;
    const tr_reply get_ok[] = { { 200, GET_P256 }, { 200, VERIFIED_TRUE } };
    const tr_reply ok[] = { { 200, VERIFIED_TRUE } };
    const char *want = "{\"kid\":\"" KID "\",\"msg\":\"AQID\",\"sign\":\""
                       P256_RAW_B64 "\",\"alg\":\"SHA256WithECDSA\"}";
    uint8_t raw[64];
    char path[300], spec[320], claim[128];
    (void)state;

    /* DER from b64:, no --alg: one get, then the raw r || s. */
    memset(&o, 0, sizeof o);
    o.sig = "b64:" P256_DER_B64;
    run(&r, &o, 1, get_ok, 2, MSG3, sizeof MSG3);
    assert_int_equal(g_ret, HEM_VERIFY_OK);
    assert_string_equal(r.out_text, "signature: valid\n");
    assert_int_equal((int)r.requests, 4);
    assert_string_equal(tr_path(&r, 3), VERIFY_PATH);
    assert_string_equal(tr_body(&r, 3), want);
    tr_expect_in(r.err_text, "note: using SHA256WithECDSA");
    assert_int_equal((int)count_token_posts(r.fake), 1);   /* one login */
    scope_claim_of(r.fake, 1, claim, sizeof claim);
    assert_string_equal(claim, "\"keymgmt:use:" KID "\"");
    tr_done(&r);

    /* The same signature raw (--p1363) from file:: the same body. */
    assert_int_equal((int)b64_decode(P256_RAW_B64, raw, sizeof raw), 64);
    tmp_path("p1363.bin", path, sizeof path);
    write_path(path, raw, sizeof raw);
    snprintf(spec, sizeof spec, "file:%s", path);
    memset(&o, 0, sizeof o);
    o.sig = spec;
    o.p1363 = true;
    run(&r, &o, 1, get_ok, 2, MSG3, sizeof MSG3);
    assert_int_equal(g_ret, HEM_VERIFY_OK);
    assert_string_equal(tr_body(&r, 3), want);
    tr_done(&r);

    /* --alg and --p1363: the signature goes as it came, no get. */
    memset(&o, 0, sizeof o);
    o.sig = spec;
    o.p1363 = true;
    o.alg = "SHA256WithECDSA";
    run(&r, &o, 1, ok, 1, MSG3, sizeof MSG3);
    assert_int_equal(g_ret, HEM_VERIFY_OK);
    assert_int_equal((int)r.requests, 3);
    assert_string_equal(tr_body(&r, 2), want);
    tr_done(&r);
    remove(path);

    /* --alg with a DER: the get gives the curve size. */
    memset(&o, 0, sizeof o);
    o.sig = "b64:" P256_DER_B64;
    o.alg = "SHA256WithECDSA";
    run(&r, &o, 1, get_ok, 2, MSG3, sizeof MSG3);
    assert_int_equal(g_ret, HEM_VERIFY_OK);
    assert_int_equal((int)r.requests, 4);
    assert_string_equal(tr_body(&r, 3), want);
    assert_null(strstr(r.err_text, "note: using"));
    tr_done(&r);
}

/* DER of r and s given as their significant bytes (no sign byte). */
static size_t der_of(const uint8_t *rv, size_t rn, const uint8_t *sv,
                     size_t sn, uint8_t *der)
{
    size_t p = 2, k;
    const uint8_t *v[2] = { rv, sv };
    size_t n[2] = { rn, sn };
    for (k = 0; k < 2; k++) {
        int pad = (v[k][0] & 0x80) != 0;
        der[p++] = 0x02;
        der[p++] = (uint8_t)(n[k] + (size_t)pad);
        if (pad) {
            der[p++] = 0x00;
        }
        memcpy(der + p, v[k], n[k]);
        p += n[k];
    }
    der[0] = 0x30;
    der[1] = (uint8_t)(p - 2);
    return p;
}

static void test_verify_der_conversion(void **state)
{
    tr_run r;
    hem_verify_opts o;
    const tr_reply get_ok[] = { { 200, GET_P256 }, { 200, VERIFIED_TRUE } };
    const tr_reply get_only[] = { { 200, GET_P256 } };
    uint8_t rv[33], sv[32], der[80], raw[64], back[132];
    size_t n, len, i, k;
    char *b, spec[200], want[300];
    (void)state;

    /* r of 31 significant bytes: left-padded to 32. */
    for (i = 0; i < 31; i++) {
        rv[i] = (uint8_t)(0x11 + i);
    }
    for (i = 0; i < 32; i++) {
        sv[i] = (uint8_t)(0x90 + i);     /* high bit: a sign byte in DER */
    }
    n = der_of(rv, 31, sv, 32, der);
    b = b64_of(der, n);
    snprintf(spec, sizeof spec, "b64:%s", b);
    free(b);
    raw[0] = 0;
    memcpy(raw + 1, rv, 31);
    memcpy(raw + 32, sv, 32);
    b = b64_of(raw, 64);
    snprintf(want, sizeof want, "\"sign\":\"%s\"", b);
    free(b);
    memset(&o, 0, sizeof o);
    o.sig = spec;
    run(&r, &o, 1, get_ok, 2, MSG3, sizeof MSG3);
    assert_int_equal(g_ret, HEM_VERIFY_OK);
    tr_expect_in(tr_body(&r, 3), want);
    tr_done(&r);

    /* A 33-byte r for a P-256 key: not this key's signature - 3, the get
     * but no verify request. */
    rv[0] = 0x01;
    for (i = 1; i < 33; i++) {
        rv[i] = (uint8_t)i;
    }
    sv[0] = 0x01;
    n = der_of(rv, 33, sv, 32, der);
    b = b64_of(der, n);
    snprintf(spec, sizeof spec, "b64:%s", b);
    free(b);
    memset(&o, 0, sizeof o);
    o.sig = spec;
    run(&r, &o, 1, get_only, 1, MSG3, sizeof MSG3);
    assert_int_equal(g_ret, HEM_VERIFY_NOT_VALID);
    assert_int_equal((int)r.requests, 3);
    tr_expect_in(r.err_text, "signature: NOT valid");
    tr_expect_in(r.err_text, "32-byte curve size");
    assert_string_equal(r.out_text, "");
    tr_done(&r);

    /* Round trip raw -> DER -> raw for every curve size, with leading zero
     * bytes and high bits in r and s. */
    {
        static const size_t HALVES[] = { 32, 48, 66 };
        uint8_t big[132], d[160];
        for (k = 0; k < 3; k++) {
            size_t half = HALVES[k];
            unsigned pattern;
            for (pattern = 0; pattern < 6; pattern++) {
                for (i = 0; i < 2 * half; i++) {
                    big[i] = (uint8_t)(i * 7u + pattern * 31u + 1u);
                }
                if (pattern & 1u) {
                    big[0] = 0;
                    big[1] = 0;                  /* r: two leading zeros */
                }
                if (pattern & 2u) {
                    big[half] = 0x80;            /* s: high bit */
                }
                if (pattern == 4) {
                    memset(big, 0, half - 1);    /* r: one byte */
                }
                len = hem_sign_ecdsa_raw_to_der(big, 2 * half, d, sizeof d);
                assert_true(len > 0);
                memset(back, 0xee, sizeof back);
                assert_int_equal(hem_sign_ecdsa_der_to_raw(d, len, half, back,
                                                           sizeof back, &n),
                                 0);
                assert_int_equal((int)n, (int)(2 * half));
                assert_memory_equal(back, big, 2 * half);
            }
        }
        /* an INTEGER 0 is not positive (REQ-TOOL-055): malformed, -1 */
        {
            static const uint8_t zr[] = { 0x30, 0x06, 0x02, 0x01, 0x00,
                                          0x02, 0x01, 0x01 };
            static const uint8_t zs[] = { 0x30, 0x06, 0x02, 0x01, 0x01,
                                          0x02, 0x01, 0x00 };
            assert_int_equal(hem_sign_ecdsa_der_to_raw(zr, sizeof zr, 32,
                                                       back, sizeof back,
                                                       &n), -1);
            assert_int_equal(hem_sign_ecdsa_der_to_raw(zs, sizeof zs, 32,
                                                       back, sizeof back,
                                                       &n), -1);
        }
        /* a P-521 DER (long-form SEQUENCE length) against half 32: -2 */
        len = hem_sign_ecdsa_raw_to_der(big, 132, d, sizeof d);
        assert_int_equal(hem_sign_ecdsa_der_to_raw(d, len, 32, back,
                                                   sizeof back, &n), -2);
    }
}

static void test_verify_verdicts_and_families(void **state)
{
    tr_run r;
    hem_verify_opts o;
    const tr_reply no_get_false[] = { { 200, VERIFIED_FALSE } };
    const tr_reply no_get_empty[] = { { 200, "{}" } };
    const tr_reply ed[] = { { 200, GET_ED25519 }, { 200, VERIFIED_TRUE } };
    const tr_reply ok[] = { { 200, VERIFIED_TRUE } };
    static uint8_t mldsa_sig[3309], digest[32];
    char path[300], spec[320];
    (void)state;

    /* {"verified":false}: 3, the verdict on stderr, nothing on stdout. */
    memset(&o, 0, sizeof o);
    o.sig = "b64:" ED_SIG_B64;
    o.alg = "Ed25519";
    run(&r, &o, 1, no_get_false, 1, MSG3, sizeof MSG3);
    assert_int_equal(g_ret, HEM_VERIFY_NOT_VALID);
    assert_string_equal(r.out_text, "");
    tr_expect_in(r.err_text, "signature: NOT valid");
    assert_int_equal((int)r.requests, 3);
    tr_done(&r);

    /* A 200 without the boolean: 1, never 0. */
    memset(&o, 0, sizeof o);
    o.sig = "b64:" ED_SIG_B64;
    o.alg = "Ed25519";
    run(&r, &o, 1, no_get_empty, 1, MSG3, sizeof MSG3);
    assert_int_equal(g_ret, HEM_VERIFY_RUNTIME);
    assert_string_equal(r.out_text, "");
    tr_done(&r);

    /* An Ed25519 key, no --alg: the get picks Ed25519; the raw 64 bytes. */
    memset(&o, 0, sizeof o);
    o.sig = "b64:" ED_SIG_B64;
    run(&r, &o, 1, ed, 2, MSG3, sizeof MSG3);
    assert_int_equal(g_ret, HEM_VERIFY_OK);
    assert_string_equal(tr_body(&r, 3),
                        "{\"kid\":\"" KID "\",\"msg\":\"AQID\",\"sign\":\""
                        ED_SIG_B64 "\",\"alg\":\"Ed25519\"}");
    tr_done(&r);

    /* ML-DSA-65, HashML-DSA-SHA256 over a 32-byte digest: the ML-DSA
     * verify with the mode, no get. */
    memset(mldsa_sig, 0x5a, sizeof mldsa_sig);
    memset(digest, 0x33, sizeof digest);
    tmp_path("mldsa.sig", path, sizeof path);
    write_path(path, mldsa_sig, sizeof mldsa_sig);
    snprintf(spec, sizeof spec, "file:%s", path);
    memset(&o, 0, sizeof o);
    o.sig = spec;
    o.alg = "HashML-DSA-SHA256";
    o.sigctx = "app";
    run(&r, &o, 1, ok, 1, digest, sizeof digest);
    assert_int_equal(g_ret, HEM_VERIFY_OK);
    assert_int_equal((int)r.requests, 3);
    assert_string_equal(tr_path(&r, 2), MLDSA_VERIFY_PATH);
    tr_expect_in(tr_body(&r, 2), "\"mode\":\"HashML-DSA-SHA256\"");
    tr_expect_in(tr_body(&r, 2), "\"ctx\":\"YXBw\"");
    tr_done(&r);
    remove(path);
}

static void usage_case(hem_verify_opts *o, const void *msg, size_t msg_len,
                       const char *needle)
{
    tr_run r;
    o->check_firmware = true;     /* the local checks come first */
    run(&r, o, 0, NULL, 0, msg, msg_len);
    assert_int_equal(g_ret, HEM_VERIFY_USAGE);
    assert_int_equal((int)r.requests, 0);
    if (needle != NULL) {
        tr_expect_in(r.err_text, needle);
    }
    tr_done(&r);
}

static void test_verify_usage(void **state)
{
    hem_verify_opts o;
    uint8_t der[80], rv[32], sv[32];
    size_t n, i;
    char *b, spec[200];
    static uint8_t big[2049];
    static char ctx256[257];
    tr_run r;
    const tr_reply ed[] = { { 200, GET_ED25519 } };
    const tr_reply p256[] = { { 200, GET_P256 } };
    (void)state;

#define RESET() memset(&o, 0, sizeof o)
    RESET(); o.sig = "b64:" P256_DER_B64; o.kid = "123";
    usage_case(&o, MSG3, sizeof MSG3, "32 hex");
    RESET();
    usage_case(&o, MSG3, sizeof MSG3, "needs --sig BYTES");
    RESET(); o.sig = "sig.b64";
    usage_case(&o, MSG3, sizeof MSG3, "--sig b64:\"$(cat FILE)\"");
    RESET(); o.sig = "b64:" P256_DER_B64;
    usage_case(&o, NULL, 0, "empty message");
    RESET(); o.sig = "b64:" P256_DER_B64;
    usage_case(&o, big, sizeof big, "2048");
    RESET(); o.sig = "b64:" ED_SIG_B64; o.alg = "Ed25519"; o.p1363 = true;
    usage_case(&o, MSG3, sizeof MSG3, "--p1363 applies to ECDSA");
    RESET(); o.sig = "b64:" ED_SIG_B64; o.alg = "HashML-DSA-SHA256";
    usage_case(&o, MSG3, sizeof MSG3, "32-byte input");
    memset(ctx256, 'c', 256);
    RESET(); o.sig = "b64:" ED_SIG_B64; o.sigctx = ctx256;
    usage_case(&o, MSG3, sizeof MSG3, "1..255");

    /* DER with a trailing byte, and a non-minimal INTEGER (a 0x00 before
     * a byte without the high bit) - with an ECDSA --alg: before any
     * request. */
    for (i = 0; i < 32; i++) {
        rv[i] = (uint8_t)(0x10 + i);
        sv[i] = (uint8_t)(0x20 + i);
    }
    n = der_of(rv, 32, sv, 32, der);
    der[n] = 0x00;
    der[1]++;                             /* the SEQUENCE claims it too */
    b = b64_of(der, n + 1);
    snprintf(spec, sizeof spec, "b64:%s", b);
    free(b);
    RESET(); o.sig = spec; o.alg = "SHA256WithECDSA";
    usage_case(&o, MSG3, sizeof MSG3, "not a DER ECDSA signature");
    der[1]--;                             /* bytes after the SEQUENCE */
    b = b64_of(der, n + 1);
    snprintf(spec, sizeof spec, "b64:%s", b);
    free(b);
    RESET(); o.sig = spec; o.alg = "SHA256WithECDSA";
    usage_case(&o, MSG3, sizeof MSG3, "not a DER ECDSA signature");
    /* an INTEGER 0 (r = 0): not positive - 2, nothing sent */
    RESET(); o.sig = "hex:3006020100020101"; o.alg = "SHA256WithECDSA";
    usage_case(&o, MSG3, sizeof MSG3, "not a DER ECDSA signature");
    {
        uint8_t nm[] = { 0x30, 0x07, 0x02, 0x02, 0x00, 0x01, 0x02, 0x01,
                         0x01 };
        b = b64_of(nm, sizeof nm);
        snprintf(spec, sizeof spec, "b64:%s", b);
        free(b);
        RESET(); o.sig = spec; o.alg = "SHA256WithECDSA";
        usage_case(&o, MSG3, sizeof MSG3, "minimal");
    }

    /* --p1363 on an Ed25519 key (the type from the get): 2, no verify. */
    RESET(); o.sig = "b64:" ED_SIG_B64; o.p1363 = true;
    run(&r, &o, 1, ed, 1, MSG3, sizeof MSG3);
    assert_int_equal(g_ret, HEM_VERIFY_USAGE);
    assert_int_equal((int)r.requests, 3);
    tr_expect_in(r.err_text, "--p1363 applies to ECDSA");
    tr_done(&r);
    /* A P-256 key without --alg and a signature that is no DER: 2 after the
     * get, no verify. */
    RESET(); o.sig = "b64:" ED_SIG_B64;
    run(&r, &o, 1, p256, 1, MSG3, sizeof MSG3);
    assert_int_equal(g_ret, HEM_VERIFY_USAGE);
    assert_int_equal((int)r.requests, 3);
    tr_expect_in(r.err_text, "pass --p1363");
    tr_done(&r);
#undef RESET
}

static int status_case(long get_status, long verify_status, char **err)
{
    tr_run r;
    hem_verify_opts o;
    tr_reply rep[2];
    size_t n = 0;
    int ret;
    memset(&o, 0, sizeof o);
    o.sig = "b64:" P256_DER_B64;
    if (get_status != 0) {
        rep[n].status = get_status;
        rep[n++].body = get_status == 200 ? GET_P256 : "{}";
    }
    if (verify_status != 0) {
        rep[n].status = verify_status;
        rep[n++].body = "{}";
    }
    run(&r, &o, 1, rep, n, MSG3, sizeof MSG3);
    ret = g_ret;
    assert_string_equal(r.out_text, "");
    *err = r.err_text;
    r.err_text = NULL;
    tr_done(&r);
    return ret;
}

static void test_verify_statuses(void **state)
{
    char *err;
    (void)state;
    assert_int_equal(status_case(200, 400, &err), HEM_VERIFY_RUNTIME);
    tr_expect_in(err, "the selector does not fit the key");
    tr_expect_in(err, "the device rejected the request");
    free(err);
    assert_int_equal(status_case(200, 404, &err), HEM_VERIFY_RUNTIME);
    tr_expect_in(err, "key not found: " KID);
    free(err);
    assert_int_equal(status_case(404, 0, &err), HEM_VERIFY_RUNTIME);
    tr_expect_in(err, "key not found: " KID);
    free(err);
    assert_int_equal(status_case(200, 409, &err), HEM_TOOL_EXIT_STATE);
    free(err);
    assert_int_equal(status_case(409, 0, &err), HEM_TOOL_EXIT_STATE);
    free(err);
}

/* sign then verify through the same fake device: the device's raw r || s,
 * re-encoded by sign, decoded by verify, goes back byte for byte. */
static void test_sign_then_verify(void **state)
{
    tr_run r;
    hem_sign_opts so;
    hem_verify_opts o;
    const tr_reply sign_reply[] = { { 200, "{\"sign\":\"" P256_RAW_B64 "\"}" } };
    const tr_reply get_ok[] = { { 200, GET_P256 }, { 200, VERIFIED_TRUE } };
    char spec[300];
    size_t n;
    (void)state;

    tr_begin(&r, 1, sign_reply, 1, MSG3, sizeof MSG3);
    memset(&so, 0, sizeof so);
    so.passphrase = EJWT_FX_PASSPHRASE;
    so.kid = KID;
    so.alg = "SHA256WithECDSA";
    so.format = HEM_SIGN_OUT_B64;
    so.out = r.out;
    so.err = r.err;
    so.in = r.in;
    assert_int_equal(hem_sign_run(r.ctx, &so), HEM_SIGN_OK);
    tr_end(&r);
    n = strlen(r.out_text);
    assert_true(n > 1 && r.out_text[n - 1] == '\n');
    r.out_text[n - 1] = '\0';
    assert_string_equal(r.out_text, P256_DER_B64);     /* DER, as 1.x */
    snprintf(spec, sizeof spec, "b64:%s", r.out_text);
    tr_done(&r);

    memset(&o, 0, sizeof o);
    o.sig = spec;
    run(&r, &o, 1, get_ok, 2, MSG3, sizeof MSG3);
    assert_int_equal(g_ret, HEM_VERIFY_OK);
    tr_expect_in(tr_body(&r, 3), "\"sign\":\"" P256_RAW_B64 "\"");
    tr_done(&r);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_verify_p256_forms),
        cmocka_unit_test(test_verify_der_conversion),
        cmocka_unit_test(test_verify_verdicts_and_families),
        cmocka_unit_test(test_verify_usage),
        cmocka_unit_test(test_verify_statuses),
        cmocka_unit_test(test_sign_then_verify),
    };
    const char *tmp = getenv("TMPDIR");
    snprintf(g_dir, sizeof g_dir, "%s", (tmp != NULL && tmp[0] != '\0')
                                            ? tmp : ".");
    return cmocka_run_group_tests(tests, NULL, NULL);
}
