/*
 * test_sign_tool.c — hem-tool `sign` (hem-tool-core hem_sign_run) driven
 * offline through the fake transport.
 *
 * verifies: REQ-TOOL-008 (message from --in FILE and from the stdin FILE
 *           signs and prints base64/hex/raw; explicit --alg skips the
 *           key-type fetch [request-sequence assert]; omitted --alg fetches
 *           the type once and picks the documented default per family;
 *           non-signing family → exit 1 naming the type with no sign
 *           request; empty/oversized message, unreadable --in, oversized
 *           --sigctx, missing kid/passphrase → exit 2 with no sign request;
 *           device 400/403/404/406 → exit 1 - a device 400 is SDK 2.0's
 *           EHEM_ERR_ARG with http_status 400, NOT a usage error, and says
 *           "the device rejected the request" (REQ-TOOL-037); 404 names
 *           the kid; 409 → exit 16 (REQ-TOOL-032). SDK 2.0 / firmware 1.3.x return ECDSA as raw r || s:
 *           hem-tool re-encodes it as the DER its 1.x output carried
 *           [fixed P-256 and P-521 vectors, cross-checked with
 *           `openssl asn1parse`], EdDSA passes through. Scripted get replies
 *           are firmware 1.3.x records [flag-set types]. Rev 3: --p1363
 *           prints the raw r || s; --deterministic sends "det":true; the
 *           five ML-DSA literals route to the ML-DSA operation with the
 *           mode sent, an ML-DSA key without --alg signs pure ML-DSA with
 *           no mode member; --p1363 on a non-ECDSA signature,
 *           --deterministic with ML-DSA, --sigctx with ML-DSA-mu and a
 *           HashML-DSA input of the wrong length → 2 with no sign
 *           request.)
 *
 * Output captured via portable tmpfile(); login fixtures mirror test_keys.c.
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
#include "sign.h"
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
    m = snprintf(payload, sizeof payload, "{\"exp\":%lld,\"k\":\"st\"}",
                 (long long)(EJWT_FX_NOW + 100000));
    sn = ehem_b64url_encode((const uint8_t *)payload, (size_t)m, seg, sizeof seg);
    assert_int_not_equal(sn, (size_t)-1);
    snprintf(resp, sizeof resp, "{\"token\":\"hdr.%s.sig\"}", seg);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, resp), 0);
}

/* Write `data` into a fresh tmpfile positioned at the start. */
static FILE *msg_file(const void *data, size_t len)
{
    FILE *f = tmpfile();
    assert_non_null(f);
    if (len > 0) {
        assert_int_equal(fwrite(data, 1, len, f), len);
    }
    rewind(f);
    return f;
}

static size_t slurp(FILE *f, char *buf, size_t cap)
{
    size_t n;
    rewind(f);
    n = fread(buf, 1, cap - 1, f);
    buf[n] = '\0';
    return n;
}

#define TEST_KID "09bd0958e1499ecfd51ea62a3f49a84c"

/* A 64-byte Ed25519 signature: the bytes 0x40..0x7f. */
#define ED_SIG_B64 "QEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaW1xdXl9gYWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXp7fH1+fw=="
#define ED_SIG_HEX "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f" \
                   "606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f"
static const char SIGN_RESP[] = "{\"sign\":\"" ED_SIG_B64 "\"}";

/* A raw P-256 r || s (64 B): r = 0x80 0x01..0x1f (high bit set → a 0x00
 * pad), s = 0x00 0x00 0x7f 0x20..0x3c (two leading zeros dropped). Its DER
 * (69 B, short form), checked with `openssl asn1parse`. */
#define P256_RAW_B64 "gAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8AAH8gISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PA=="
#define P256_DER_B64 "MEMCIQCAAQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHwIefyAhIiMkJSYnKCkqKywtLi8wMTIzNDU2Nzg5Ojs8"
#define P256_DER_HEX "3043022100800102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f" \
                     "021e7f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c"
/* A raw P-521 r || s (132 B): r = 0x01 0xaa x65, s = 0x00 0x80 0x55 x64
 * (the leading zero dropped, then a 0x00 pad for the high bit). Its DER
 * (139 B) takes the long-form SEQUENCE length 0x81 0x88. */
#define P521_RAW_B64 "AaqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqAIBVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVV"
#define P521_DER_B64 "MIGIAkIBqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqoCQgCAVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVQ=="

typedef struct run_result {
    int    ret;
    char   out[1024];
    size_t out_len;
    char   err[1024];
    size_t requests;
    char   last_body[512];   /* body of the LAST captured request ("" if none) */
} run_result;

/*
 * Run hem_sign_run with a scripted transport. `responses` are pushed in
 * order after the login pair (when with_login). The message comes from a
 * tmpfile-backed `o->in` unless in_path is given.
 */
/* The rev 3 flags for the next run_sign (reset after each run). */
static int g_det, g_p1363;

static void run_sign(run_result *r, int with_login,
                     const char *const *responses, size_t response_count,
                     const char *kid, const char *alg, const char *passphrase,
                     const void *msg, size_t msg_len,
                     const char *in_path, const char *sigctx,
                     hem_sign_format format)
{
    ehem_transport *fake = fake_transport_new();
    FILE *out = tmpfile();
    FILE *errf = tmpfile();
    FILE *in = (in_path == NULL) ? msg_file(msg, msg_len) : NULL;
    hem_sign_opts o;
    size_t i;

    assert_non_null(fake);
    assert_non_null(out);
    assert_non_null(errf);
    set_now(EJWT_FX_NOW);
    if (with_login) {
        push_login(fake);
    }
    for (i = 0; i < response_count; i++) {
        assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                      responses[i]), 0);
    }

    ehem_ctx *ctx = ctx_with(fake);
    memset(&o, 0, sizeof o);
    o.passphrase = passphrase;
    o.kid = kid;
    o.alg = alg;
    o.in_path = in_path;
    o.sigctx = sigctx;
    o.format = format;
    o.deterministic = g_det != 0;
    o.p1363 = g_p1363 != 0;
    g_det = g_p1363 = 0;
    o.out = out;
    o.err = errf;
    o.in = in;

    memset(r, 0, sizeof *r);
    r->ret = hem_sign_run(ctx, &o);
    r->out_len = slurp(out, r->out, sizeof r->out);
    slurp(errf, r->err, sizeof r->err);
    r->requests = fake_transport_request_count(fake);
    r->last_body[0] = '\0';
    if (r->requests > 0) {
        const fake_captured_request *req =
            fake_transport_request(fake, r->requests - 1);
        if (req != NULL && req->body != NULL) {
            snprintf(r->last_body, sizeof r->last_body, "%s",
                     (const char *)req->body);
        }
    }

    fclose(out);
    fclose(errf);
    if (in != NULL) {
        fclose(in);
    }
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* -------------------------------------------------------------------------- */

static void test_sign_explicit_alg_formats(void **state)
{
    (void)state;
    run_result r;
    const char *resp[] = { SIGN_RESP };
    const uint8_t msg[3] = { 1, 2, 3 };          /* b64 "AQID" */

    /* Base64 (default): signature line + trailing newline; NO get request —
     * login (2) + sign (1) only. */
    run_sign(&r, 1, resp, 1, TEST_KID, "Ed25519", EJWT_FX_PASSPHRASE,
             msg, sizeof msg, NULL, NULL, HEM_SIGN_OUT_B64);
    assert_int_equal(r.ret, HEM_SIGN_OK);
    assert_string_equal(r.out, ED_SIG_B64 "\n");
    assert_int_equal((int)r.requests, 3);
    assert_string_equal(r.last_body,
                        "{\"kid\":\"" TEST_KID "\",\"msg\":\"AQID\","
                        "\"alg\":\"Ed25519\"}");

    /* Hex. */
    run_sign(&r, 1, resp, 1, TEST_KID, "Ed25519", EJWT_FX_PASSPHRASE,
             msg, sizeof msg, NULL, NULL, HEM_SIGN_OUT_HEX);
    assert_int_equal(r.ret, HEM_SIGN_OK);
    assert_string_equal(r.out, ED_SIG_HEX "\n");

    /* Raw: exactly the signature bytes. */
    run_sign(&r, 1, resp, 1, TEST_KID, "Ed25519", EJWT_FX_PASSPHRASE,
             msg, sizeof msg, NULL, NULL, HEM_SIGN_OUT_RAW);
    assert_int_equal(r.ret, HEM_SIGN_OK);
    assert_int_equal((int)r.out_len, 64);
    assert_memory_equal(r.out, "\x40\x41\x42\x43", 4);
    assert_int_equal((unsigned char)r.out[63], 0x7f);
}

static void test_sign_sigctx_in_body(void **state)
{
    (void)state;
    run_result r;
    const char *resp[] = { SIGN_RESP };
    const uint8_t msg[1] = { 0x72 };             /* b64 "cg==" */

    run_sign(&r, 1, resp, 1, TEST_KID, "Ed25519ctx", EJWT_FX_PASSPHRASE,
             msg, sizeof msg, NULL, "fo", HEM_SIGN_OUT_B64);
    assert_int_equal(r.ret, HEM_SIGN_OK);
    assert_string_equal(r.last_body,
                        "{\"kid\":\"" TEST_KID "\",\"msg\":\"cg==\","
                        "\"alg\":\"Ed25519ctx\",\"ctx\":\"Zm8=\"}");
}

static void test_sign_default_alg_lookup(void **state)
{
    (void)state;
    run_result r;
    const uint8_t msg[3] = { 1, 2, 3 };

    /* ED25519 → Ed25519; the get rides the SAME token (login 2 + get + sign
     * = 4 requests, no second login). */
    const char *ed[] = { "{\"created\":1,\"type\":\"ATT,PKEY,ExDSA,ED25519\","
                         "\"label\":\"k\",\"updated\":1,"
                         "\"pubkey\":\"" ED_SIG_B64 "\"}", SIGN_RESP };
    run_sign(&r, 1, ed, 2, TEST_KID, NULL, EJWT_FX_PASSPHRASE,
             msg, sizeof msg, NULL, NULL, HEM_SIGN_OUT_B64);
    assert_int_equal(r.ret, HEM_SIGN_OK);
    assert_int_equal((int)r.requests, 4);
    assert_non_null(strstr(r.last_body, "\"alg\":\"Ed25519\""));
    assert_non_null(strstr(r.err, "note: using Ed25519"));

    /* ATT,PKEY,ECDH,ExDSA,SECP256R1 → SHA256WithECDSA; the device's raw
     * r || s comes out as DER. */
    const char *p256[] = { "{\"created\":1,"
                           "\"type\":\"ATT,PKEY,ECDH,ExDSA,SECP256R1\","
                           "\"label\":\"p\",\"updated\":1,"
                           "\"pubkey\":\"AgECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8g\"}",
                           "{\"sign\":\"" P256_RAW_B64 "\"}" };
    run_sign(&r, 1, p256, 2, TEST_KID, NULL, EJWT_FX_PASSPHRASE,
             msg, sizeof msg, NULL, NULL, HEM_SIGN_OUT_B64);
    assert_int_equal(r.ret, HEM_SIGN_OK);
    assert_non_null(strstr(r.last_body, "\"alg\":\"SHA256WithECDSA\""));
    assert_string_equal(r.out, P256_DER_B64 "\n");
}

static void test_sign_non_signing_family(void **state)
{
    (void)state;
    run_result r;
    const uint8_t msg[3] = { 1, 2, 3 };
    const char *x255[] = { "{\"created\":1,\"type\":\"ATT,PKEY,ECDH,CURVE25519\","
                           "\"label\":\"x\",\"updated\":1,"
                           "\"pubkey\":\"" ED_SIG_B64 "\"}" };

    run_sign(&r, 1, x255, 1, TEST_KID, NULL, EJWT_FX_PASSPHRASE,
             msg, sizeof msg, NULL, NULL, HEM_SIGN_OUT_B64);
    assert_int_equal(r.ret, HEM_SIGN_RUNTIME);
    /* Names the type; issued NO sign request (login 2 + get = 3). */
    assert_non_null(strstr(r.err, "'ATT,PKEY,ECDH,CURVE25519'"));
    assert_int_equal((int)r.requests, 3);
}

static void test_sign_message_sources(void **state)
{
    (void)state;
    run_result r;
    const char *resp[] = { SIGN_RESP };
    char path[64];

    /* --in FILE: binary content, incl. a NUL byte. */
    snprintf(path, sizeof path, "test_sign_tool_msg.tmp");
    FILE *f = fopen(path, "wb");
    assert_non_null(f);
    assert_int_equal((int)fwrite("a\0b", 1, 3, f), 3);
    fclose(f);

    run_sign(&r, 1, resp, 1, TEST_KID, "Ed25519", EJWT_FX_PASSPHRASE,
             NULL, 0, path, NULL, HEM_SIGN_OUT_B64);
    remove(path);
    assert_int_equal(r.ret, HEM_SIGN_OK);
    assert_non_null(strstr(r.last_body, "\"msg\":\"YQBi\""));  /* b64("a\0b") */

    /* Unreadable --in → usage, no traffic at all. */
    run_sign(&r, 0, NULL, 0, TEST_KID, "Ed25519", EJWT_FX_PASSPHRASE,
             NULL, 0, "definitely/not/a/file.bin", NULL, HEM_SIGN_OUT_B64);
    assert_int_equal(r.ret, HEM_SIGN_USAGE);
    assert_int_equal((int)r.requests, 0);
}

static void test_sign_usage_errors(void **state)
{
    (void)state;
    run_result r;
    static uint8_t big[EHEM_SIGN_MSG_MAX + 1];
    static char big_ctx[EHEM_SIGN_SIG_CTX_MAX + 2];
    const uint8_t msg[1] = { 0x41 };

    /* Missing passphrase / kid / malformed kid. */
    run_sign(&r, 0, NULL, 0, TEST_KID, "Ed25519", NULL, msg, 1, NULL, NULL,
             HEM_SIGN_OUT_B64);
    assert_int_equal(r.ret, HEM_SIGN_USAGE);
    run_sign(&r, 0, NULL, 0, NULL, "Ed25519", EJWT_FX_PASSPHRASE, msg, 1,
             NULL, NULL, HEM_SIGN_OUT_B64);
    assert_int_equal(r.ret, HEM_SIGN_USAGE);
    run_sign(&r, 0, NULL, 0, "nope", "Ed25519", EJWT_FX_PASSPHRASE, msg, 1,
             NULL, NULL, HEM_SIGN_OUT_B64);
    assert_int_equal(r.ret, HEM_SIGN_USAGE);

    /* Empty and oversized message. */
    run_sign(&r, 0, NULL, 0, TEST_KID, "Ed25519", EJWT_FX_PASSPHRASE,
             NULL, 0, NULL, NULL, HEM_SIGN_OUT_B64);
    assert_int_equal(r.ret, HEM_SIGN_USAGE);
    memset(big, 0x41, sizeof big);
    run_sign(&r, 0, NULL, 0, TEST_KID, "Ed25519", EJWT_FX_PASSPHRASE,
             big, sizeof big, NULL, NULL, HEM_SIGN_OUT_B64);
    assert_int_equal(r.ret, HEM_SIGN_USAGE);

    /* Oversized --sigctx. */
    memset(big_ctx, 'c', sizeof big_ctx - 1);
    big_ctx[sizeof big_ctx - 1] = '\0';
    run_sign(&r, 0, NULL, 0, TEST_KID, "Ed25519ctx", EJWT_FX_PASSPHRASE,
             msg, 1, NULL, big_ctx, HEM_SIGN_OUT_B64);
    assert_int_equal(r.ret, HEM_SIGN_USAGE);

    /* None of the above reached the transport. */
    assert_int_equal((int)r.requests, 0);
}

/* One explicit-alg sign against a scripted device `status` (empty body,
 * the firmware 1.3.x error shape); returns the exit code, captures err. */
static int sign_device_status(long status, char *err_buf, size_t err_cap)
{
    const uint8_t msg[1] = { 0x41 };
    ehem_transport *fake = fake_transport_new();
    FILE *out = tmpfile(), *errf = tmpfile(), *in = msg_file(msg, 1);
    hem_sign_opts o;
    int ret;

    assert_non_null(fake);
    set_now(EJWT_FX_NOW);
    push_login(fake);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, status,
                                                  NULL), 0);
    ehem_ctx *ctx = ctx_with(fake);
    memset(&o, 0, sizeof o);
    o.passphrase = EJWT_FX_PASSPHRASE;
    o.kid = TEST_KID;
    o.alg = "Ed25519";
    o.format = HEM_SIGN_OUT_B64;
    o.out = out; o.err = errf; o.in = in;
    ret = hem_sign_run(ctx, &o);
    slurp(errf, err_buf, err_cap);
    fclose(out); fclose(errf); fclose(in);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
    return ret;
}

static void test_sign_device_errors(void **state)
{
    (void)state;
    char err[1024];

    /* 403 (wrong scope / sub M) → runtime failure. */
    assert_int_equal(sign_device_status(403, err, sizeof err), HEM_SIGN_RUNTIME);
    assert_non_null(strstr(err, "EHEM_ERR_SCOPE_DENIED"));

    /* 400 (not an ExDSA key / alg does not fit the curve): SDK 2.0
     * EHEM_ERR_ARG with http_status 400 - a runtime failure, not usage. */
    assert_int_equal(sign_device_status(400, err, sizeof err), HEM_SIGN_RUNTIME);
    assert_non_null(strstr(err, "http status: 400"));
    /* verifies: REQ-TOOL-037 */
    assert_non_null(strstr(err, "the device rejected the request (HTTP 400)"));

    /* 404 (kid not found) → runtime, naming the kid. */
    assert_int_equal(sign_device_status(404, err, sizeof err), HEM_SIGN_RUNTIME);
    assert_non_null(strstr(err, "key not found: " TEST_KID));

    /* 406 (the signing library failed) → runtime. */
    assert_int_equal(sign_device_status(406, err, sizeof err), HEM_SIGN_RUNTIME);
    assert_non_null(strstr(err, "EHEM_ERR_DEVICE"));

    /* 409 (self-test failure / busy / repository not ready) → the
     * device-state exit 16 with the state line (verifies: REQ-TOOL-032). */
    assert_int_equal(sign_device_status(409, err, sizeof err), HEM_TOOL_EXIT_STATE);
    assert_non_null(strstr(err, "hem-tool status"));
    assert_non_null(strstr(err, "EHEM_ERR_STATE"));
    assert_non_null(strstr(err, "current state"));
}

/* Explicit SHA512WithECDSA on a P-521 key: the 132-byte raw r || s comes
 * out as the 139-byte DER with the long-form length, in base64, hex and raw. */
static void test_sign_ecdsa_der_output(void **state)
{
    (void)state;
    run_result r;
    const char *resp[] = { "{\"sign\":\"" P521_RAW_B64 "\"}" };
    const uint8_t msg[3] = { 1, 2, 3 };

    run_sign(&r, 1, resp, 1, TEST_KID, "SHA512WithECDSA", EJWT_FX_PASSPHRASE,
             msg, sizeof msg, NULL, NULL, HEM_SIGN_OUT_B64);
    assert_int_equal(r.ret, HEM_SIGN_OK);
    assert_string_equal(r.out, P521_DER_B64 "\n");
    assert_int_equal((int)r.requests, 3);

    run_sign(&r, 1, resp, 1, TEST_KID, "SHA512WithECDSA", EJWT_FX_PASSPHRASE,
             msg, sizeof msg, NULL, NULL, HEM_SIGN_OUT_RAW);
    assert_int_equal(r.ret, HEM_SIGN_OK);
    assert_int_equal((int)r.out_len, 139);
    assert_memory_equal(r.out, "\x30\x81\x88\x02\x42\x01\xaa", 7);

    /* P-256 in hex. */
    const char *resp256[] = { "{\"sign\":\"" P256_RAW_B64 "\"}" };
    run_sign(&r, 1, resp256, 1, TEST_KID, "SHA256WithECDSA",
             EJWT_FX_PASSPHRASE, msg, sizeof msg, NULL, NULL,
             HEM_SIGN_OUT_HEX);
    assert_int_equal(r.ret, HEM_SIGN_OK);
    assert_string_equal(r.out, P256_DER_HEX "\n");

    /* A length that is no raw ECDSA signature passes through unchanged. */
    const char *odd[] = { "{\"sign\":\"AQID\"}" };
    run_sign(&r, 1, odd, 1, TEST_KID, "SHA256WithECDSA", EJWT_FX_PASSPHRASE,
             msg, sizeof msg, NULL, NULL, HEM_SIGN_OUT_HEX);
    assert_int_equal(r.ret, HEM_SIGN_OK);
    assert_string_equal(r.out, "010203\n");
}

/* hem_sign_ecdsa_der_max / hem_sign_ecdsa_raw_to_der on fixed vectors. */
static void test_sign_ecdsa_der_vectors(void **state)
{
    (void)state;
    uint8_t raw[132], der[141];
    size_t i;

    assert_int_equal((int)hem_sign_ecdsa_der_max(64), 72);
    assert_int_equal((int)hem_sign_ecdsa_der_max(96), 104);
    assert_int_equal((int)hem_sign_ecdsa_der_max(132), 141);
    assert_int_equal((int)hem_sign_ecdsa_der_max(0), 0);
    assert_int_equal((int)hem_sign_ecdsa_der_max(63), 0);
    assert_int_equal((int)hem_sign_ecdsa_der_max(134), 0);

    /* P-256: r = 0x80 0x01..0x1f, s = 0x00 0x00 0x7f 0x20..0x3c. */
    raw[0] = 0x80;
    for (i = 1; i < 32; i++) raw[i] = (uint8_t)i;
    raw[32] = 0; raw[33] = 0; raw[34] = 0x7f;
    for (i = 35; i < 64; i++) raw[i] = (uint8_t)(0x20 + i - 35);
    assert_int_equal((int)hem_sign_ecdsa_raw_to_der(raw, 64, der, sizeof der), 69);
    assert_memory_equal(der, "\x30\x43\x02\x21\x00\x80\x01", 7);
    assert_memory_equal(der + 37, "\x02\x1e\x7f\x20", 4);
    assert_int_equal(der[68], 0x3c);

    /* Worst case P-384: both halves with the high bit → 104 B, short form
     * (body 102). */
    memset(raw, 0xff, 96);
    assert_int_equal((int)hem_sign_ecdsa_raw_to_der(raw, 96, der, sizeof der), 104);
    assert_memory_equal(der, "\x30\x66\x02\x31\x00\xff", 6);

    /* Worst case P-521 → 141 B with the long form 0x81 0x8a. */
    memset(raw, 0xff, 132);
    assert_int_equal((int)hem_sign_ecdsa_raw_to_der(raw, 132, der, sizeof der), 141);
    assert_memory_equal(der, "\x30\x81\x8a\x02\x43\x00\xff", 7);

    /* Zero halves: each INTEGER is the single byte 0x00. */
    memset(raw, 0, 64);
    assert_int_equal((int)hem_sign_ecdsa_raw_to_der(raw, 64, der, sizeof der), 8);
    assert_memory_equal(der, "\x30\x06\x02\x01\x00\x02\x01\x00", 8);

    /* Bad length, too-small buffer, NULLs → 0. */
    assert_int_equal((int)hem_sign_ecdsa_raw_to_der(raw, 65, der, sizeof der), 0);
    memset(raw, 0xff, 64);
    assert_int_equal((int)hem_sign_ecdsa_raw_to_der(raw, 64, der, 71), 0);
    assert_int_equal((int)hem_sign_ecdsa_raw_to_der(raw, 64, der, 72), 72);
    assert_int_equal((int)hem_sign_ecdsa_raw_to_der(NULL, 64, der, 72), 0);
    assert_int_equal((int)hem_sign_ecdsa_raw_to_der(raw, 64, NULL, 72), 0);
}

/* --p1363 prints the device's raw r || s; --deterministic sends "det". */
static void test_sign_p1363_and_deterministic(void **state)
{
    (void)state;
    run_result r;
    const char *resp[] = { "{\"sign\":\"" P256_RAW_B64 "\"}" };
    const uint8_t msg[3] = { 1, 2, 3 };

    g_p1363 = 1;
    run_sign(&r, 1, resp, 1, TEST_KID, "SHA256WithECDSA", EJWT_FX_PASSPHRASE,
             msg, sizeof msg, NULL, NULL, HEM_SIGN_OUT_B64);
    assert_int_equal(r.ret, HEM_SIGN_OK);
    assert_string_equal(r.out, P256_RAW_B64 "\n");

    g_det = 1;
    run_sign(&r, 1, resp, 1, TEST_KID, "SHA256WithECDSA", EJWT_FX_PASSPHRASE,
             msg, sizeof msg, NULL, NULL, HEM_SIGN_OUT_B64);
    assert_int_equal(r.ret, HEM_SIGN_OK);
    assert_non_null(strstr(r.last_body, "\"det\":true"));
    assert_string_equal(r.out, P256_DER_B64 "\n");      /* DER by default */
}

/* ML-DSA: an explicit mode literal goes to the ML-DSA operation with the
 * mode member; an MLDSA65 key without --alg signs pure ML-DSA (no mode). */
static void test_sign_mldsa_routing(void **state)
{
    (void)state;
    run_result r;
    const char *resp[] = { "{\"alg\":\"MLDSA65\",\"sign\":\"BAULDA==\"}" };
    const uint8_t msg[3] = { 1, 2, 3 };
    uint8_t digest[32];

    run_sign(&r, 1, resp, 1, TEST_KID, "ML-DSA", EJWT_FX_PASSPHRASE,
             msg, sizeof msg, NULL, "fo", HEM_SIGN_OUT_B64);
    assert_int_equal(r.ret, HEM_SIGN_OK);
    assert_string_equal(r.out, "BAULDA==\n");
    assert_string_equal(r.last_body, "{\"kid\":\"" TEST_KID "\",\"msg\":\"AQID\","
                                     "\"ctx\":\"Zm8=\",\"mode\":\"ML-DSA\"}");

    memset(digest, 0x11, sizeof digest);
    run_sign(&r, 1, resp, 1, TEST_KID, "HashML-DSA-SHA256", EJWT_FX_PASSPHRASE,
             digest, sizeof digest, NULL, NULL, HEM_SIGN_OUT_HEX);
    assert_int_equal(r.ret, HEM_SIGN_OK);
    assert_string_equal(r.out, "04050b0c\n");
    assert_non_null(strstr(r.last_body, "\"mode\":\"HashML-DSA-SHA256\""));

    const char *key[] = { "{\"created\":1,\"type\":\"ATT,PKEY,PQC,MLDSA65\","
                          "\"label\":\"m\",\"updated\":1}", resp[0] };
    run_sign(&r, 1, key, 2, TEST_KID, NULL, EJWT_FX_PASSPHRASE,
             msg, sizeof msg, NULL, NULL, HEM_SIGN_OUT_B64);
    assert_int_equal(r.ret, HEM_SIGN_OK);
    assert_int_equal((int)r.requests, 4);
    assert_string_equal(r.last_body,
                        "{\"kid\":\"" TEST_KID "\",\"msg\":\"AQID\"}");
    assert_non_null(strstr(r.err, "note: using ML-DSA"));

    /* --deterministic on the default ML-DSA: refused after the key read,
     * before any sign request. */
    g_det = 1;
    run_sign(&r, 1, key, 1, TEST_KID, NULL, EJWT_FX_PASSPHRASE,
             msg, sizeof msg, NULL, NULL, HEM_SIGN_OUT_B64);
    assert_int_equal(r.ret, HEM_SIGN_USAGE);
    assert_int_equal((int)r.requests, 3);
}

/* The selector-dependent local checks: exit 2, nothing sent. */
static void test_sign_option_conflicts(void **state)
{
    (void)state;
    run_result r;
    const uint8_t msg[3] = { 1, 2, 3 };
    uint8_t mu[64];
    memset(mu, 7, sizeof mu);

    g_p1363 = 1;
    run_sign(&r, 0, NULL, 0, TEST_KID, "Ed25519", EJWT_FX_PASSPHRASE,
             msg, sizeof msg, NULL, NULL, HEM_SIGN_OUT_B64);
    assert_int_equal(r.ret, HEM_SIGN_USAGE);
    assert_int_equal((int)r.requests, 0);
    assert_non_null(strstr(r.err, "--p1363 applies to ECDSA"));

    g_det = 1;
    run_sign(&r, 0, NULL, 0, TEST_KID, "ML-DSA", EJWT_FX_PASSPHRASE,
             msg, sizeof msg, NULL, NULL, HEM_SIGN_OUT_B64);
    assert_int_equal(r.ret, HEM_SIGN_USAGE);
    assert_int_equal((int)r.requests, 0);
    assert_non_null(strstr(r.err, "hedged"));

    run_sign(&r, 0, NULL, 0, TEST_KID, "ML-DSA-mu", EJWT_FX_PASSPHRASE,
             mu, sizeof mu, NULL, "fo", HEM_SIGN_OUT_B64);
    assert_int_equal(r.ret, HEM_SIGN_USAGE);
    assert_int_equal((int)r.requests, 0);

    run_sign(&r, 0, NULL, 0, TEST_KID, "HashML-DSA-SHA384", EJWT_FX_PASSPHRASE,
             msg, sizeof msg, NULL, NULL, HEM_SIGN_OUT_B64);
    assert_int_equal(r.ret, HEM_SIGN_USAGE);
    assert_int_equal((int)r.requests, 0);
    assert_non_null(strstr(r.err, "48-byte input"));

    assert_true(hem_sign_alg_is_mldsa("ML-DSA-mu"));
    assert_false(hem_sign_alg_is_mldsa("ml-dsa"));
    assert_false(hem_sign_alg_is_mldsa(NULL));
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_sign_explicit_alg_formats),
        cmocka_unit_test(test_sign_p1363_and_deterministic),
        cmocka_unit_test(test_sign_mldsa_routing),
        cmocka_unit_test(test_sign_option_conflicts),
        cmocka_unit_test(test_sign_sigctx_in_body),
        cmocka_unit_test(test_sign_default_alg_lookup),
        cmocka_unit_test(test_sign_non_signing_family),
        cmocka_unit_test(test_sign_message_sources),
        cmocka_unit_test(test_sign_usage_errors),
        cmocka_unit_test(test_sign_device_errors),
        cmocka_unit_test(test_sign_ecdsa_der_output),
        cmocka_unit_test(test_sign_ecdsa_der_vectors),
    };
    if (ehem_global_init() != EHEM_OK) {
        return 1;
    }
    int failed = cmocka_run_group_tests(tests, NULL, NULL);
    ehem_global_cleanup();
    return failed;
}
