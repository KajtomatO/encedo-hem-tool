/*
 * test_attest_tool.c - hem-tool `attest show` / `attest token`
 * (hem-tool-core attest_cmd.c) driven offline through the fake transport,
 * with the firmware 1.3.x replies shaped as the SDK's tests/unit/test_attest.c
 * (the OAS 1.3.1 nonce example and its crt; {"attestation": <JWS>}).
 *
 * verifies: REQ-TOOL-064 (no option -> one GET /api/system/config/
 *           attestation with one system:config login; stdout `genuine:`,
 *           `crt:` as scripted and the crt-serial / crt-subject-cn /
 *           crt-valid lines of the scripted certificate; a reply with csr
 *           and key -> those lines; genuine alone -> the note on stderr;
 *           --nonce hex:<32 B> -> the base64url path and the bound token; an
 *           unbound token -> 1; the UNVERIFIED line on stderr every time;
 *           --nonce of 31 / 65 bytes or unprefixed -> 2 with zero requests;
 *           409 -> 16; 500 atecc_3 -> 1 naming the slot 1 key read),
 *           REQ-TOOL-065 (--aud v --nonce hex:<32 B> sends exactly {nonce,
 *           aud} with one keymgmt:search login and prints jwt / header /
 *           payload; KID --metadata --pop signature adds kid,
 *           include_metadata, pop_args {} under keymgmt:use:KID; --pop ecdh
 *           --pop-arg F pop_args {verifier_eph_pub}; no --nonce -> 32 bytes
 *           of the OS random hook, sent and printed as `nonce:`; non-ASCII
 *           JSON written as \uXXXX (a surrogate pair above U+FFFF); every
 *           usage case -> 2 with zero requests and no random draw; 400 -> 1
 *           with the PoP hint, 403 -> 1 naming the scope rule, 500 atecc_6
 *           -> 1, 409 -> 16; the UNVERIFIED line),
 *           REQ-TOOL-029 (the printed JSON is 7-bit ASCII)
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
#include "proto_auth.h"
#include "ejwt.h"
#include "transport.h"
#include "fake_transport.h"
#include "fixtures/ejwt_login_vector.h"
#include "scope_claim.h"
#include "tool_run.h"

#include "attest_cmd.h"
#include "osrand.h"
#include "tool_auth.h"

#define KID "65d73cc0f9e79dfaf2371f97fc5799e4"
#define ATT_PATH "/api/system/config/attestation"

/* The OAS 1.3.1 nonce example (the SDK's test_attest.c). */
#define GEN_TAIL \
    ".FgGbp8ddkg5JjxKlt36pUNHKKQQ=.MTc5NDU3NjI0MQ==.7c5ee794usph3MBmjgiyW4h" \
    "FzxC3A8NCv4SQrmmhyHxuJA9RI9TZZnzEZjWwiFkxr2b2lX/gIRmMcmjp8Qa4Dg=="
#define OAS_NONCE_URL "0_Q1mVztdnCQ79uYI4mKmM6OvgopFAeaj5z5IKOkzRA"
#define OAS_NONCE_HEX \
    "d3f435995ced767090efdb9823898a98ce8ebe0a2914079a8f9cf920a3a4cd10"
#define OAS_CRT \
    "MIICBTCCAaugAwIBAgICAK8wCgYIKoZIzj0EAwIwQTELMAkGA1UEBhMCVUsxEzARBgNV" \
    "BAoMCkVuY2VkbyBMdGQxHTAbBgNVBAMMFEVuY2VkbyBQUEEgRGV2aWNlIENBMCAXDTI2" \
    "MDMwMjAwMDAwMFoYDzIwNTEwMzAyMDAwMDAwWjBAMQswCQYDVQQGEwJVSzETMBEGA1UE" \
    "CgwKRW5jZWRvIEx0ZDEcMBoGA1UEAwwTIzAxMjNhNWY2MWM5ZTJkNGJlZTBZMBMGByqG" \
    "SM49AgEGCCqGSM49AwEHA0IABPEun7kkLNMTgPS5OhOhVyF0ZtLg/st4jIdY+pbcJeMY" \
    "aV0KWJmOFDkpVB2Q5mv3C8B4v/BrPqiT+nWVPjpas9ejgZEwgY4wDAYDVR0TAQH/BAIw" \
    "ADAdBgNVHQ4EFgQU3Osd456KNpsy49XnydzOCL+KWr0wHwYDVR0jBBgwFoAU91TkFGP4" \
    "b5BTMfw9MUbwkR99DGwwDgYDVR0PAQH/BAQDAgeAMC4GA1UdEQQnMCWgIwYJKwYBBAGD" \
    "tycBoBYEFKUkvJfX3EHnOB6bd6TrpNWAIdl6MAoGCCqGSM49BAMCA0gAMEUCIQD0NsEn" \
    "Yx0itdSMpkrvpVav/oZGX3cTsFR53J88pa/5PAIgJRkcJMV8/C/zdKCgKHaTFYlU2cpu" \
    "9dRzCXx7g44BiWw="

/* The pattern p[i] = 0xA2 + i (32 bytes) and its standard base64. */
#define NONCE32_HEX \
    "a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1"
#define NONCE32_STD "oqOkpaanqKmqq6ytrq+wsbKztLW2t7i5uru8vb6/wME="

static int g_ret;
static unsigned g_draws;
static char g_dir[256];

static int fixed_random(uint8_t *buf, size_t n)
{
    size_t i;
    g_draws++;
    for (i = 0; i < n; i++) {
        buf[i] = (uint8_t)(0xA2 + i);
    }
    return 0;
}

static void run(tr_run *r, hem_attest_opts *o, int token, int login,
                const tr_reply *replies, size_t n)
{
    tr_begin(r, login, replies, n, NULL, 0);
    if (o->passphrase == NULL && !o->mobile) {
        o->passphrase = EJWT_FX_PASSPHRASE;
    }
    o->out = r->out;
    o->err = r->err;
    g_draws = 0;
    g_ret = token ? hem_attest_token_run(r->ctx, o)
                  : hem_attest_show_run(r->ctx, o);
    tr_end(r);
}

/* --- attest show ---------------------------------------------------------- */

static void test_show(void **state)
{
    tr_run r;
    hem_attest_opts o;
    const tr_reply crt[] = { { 200, "{\"crt\":\"" OAS_CRT "\",\"genuine\":"
                                    "\"FgGb.MTc5.7c5e\"}" } };
    const tr_reply csr[] = { { 200, "{\"csr\":\"Q1NS\",\"key\":\"S0VZ\","
                                    "\"genuine\":\"a.b.c\"}" } };
    const tr_reply bare[] = { { 200, "{\"genuine\":\"a.b.c\"}" } };
    const tr_reply bound[] = { { 200, "{\"crt\":\"" OAS_CRT "\",\"genuine\":\""
                                      OAS_NONCE_URL GEN_TAIL "\"}" } };
    const tr_reply nogen[] = { { 200, "{\"crt\":\"" OAS_CRT "\"}" } };
    char claim[128];
    (void)state;

    memset(&o, 0, sizeof o);
    run(&r, &o, 0, 1, crt, 1);
    assert_int_equal(g_ret, HEM_ATTEST_OK);
    assert_int_equal((int)r.requests, 3);
    assert_string_equal(tr_path(&r, 2), ATT_PATH);
    assert_string_equal(r.out_text,
                        "genuine: FgGb.MTc5.7c5e\n"
                        "crt: " OAS_CRT "\n"
                        "crt-serial: AF\n"
                        "crt-subject-cn: #0123a5f61c9e2d4bee\n"
                        "crt-valid: 2026-03-02T00:00:00Z .. "
                        "2051-03-02T00:00:00Z\n");
    tr_expect_in(r.err_text, "note: UNVERIFIED - hem-tool checks no "
                             "attestation signature");
    assert_int_equal((int)count_token_posts(r.fake), 1);
    scope_claim_of(r.fake, 1, claim, sizeof claim);
    assert_string_equal(claim, "\"system:config\"");
    tr_done(&r);

    memset(&o, 0, sizeof o);
    run(&r, &o, 0, 1, csr, 1);
    assert_int_equal(g_ret, HEM_ATTEST_OK);
    assert_string_equal(r.out_text, "genuine: a.b.c\ncsr: Q1NS\nkey: S0VZ\n");
    assert_null(strstr(r.err_text, "neither a certificate"));
    tr_done(&r);

    memset(&o, 0, sizeof o);
    run(&r, &o, 0, 1, bare, 1);
    assert_int_equal(g_ret, HEM_ATTEST_OK);
    assert_string_equal(r.out_text, "genuine: a.b.c\n");
    tr_expect_in(r.err_text, "neither a certificate nor a CSR");
    tr_expect_in(r.err_text, "UNVERIFIED");
    tr_done(&r);

    /* --nonce: the base64url path; the bound token printed. */
    memset(&o, 0, sizeof o);
    o.nonce = "hex:" OAS_NONCE_HEX;
    run(&r, &o, 0, 1, bound, 1);
    assert_int_equal(g_ret, HEM_ATTEST_OK);
    assert_string_equal(tr_path(&r, 2), ATT_PATH "/" OAS_NONCE_URL);
    tr_expect_in(r.out_text, "genuine: " OAS_NONCE_URL GEN_TAIL "\n");
    tr_done(&r);

    /* A token not bound to the nonce: 1. */
    memset(&o, 0, sizeof o);
    o.nonce = "hex:" NONCE32_HEX;
    run(&r, &o, 0, 1, bound, 1);
    assert_int_equal(g_ret, HEM_ATTEST_RUNTIME);
    assert_string_equal(r.out_text, "");
    tr_expect_in(r.err_text, "not bound to the sent nonce");
    tr_expect_in(r.err_text, "UNVERIFIED");
    tr_done(&r);

    /* A malformed reply (no `genuine`) with --nonce: 1, and no "not bound"
     * line - EHEM_ERR_PROTOCOL alone does not blame the binding. */
    memset(&o, 0, sizeof o);
    o.nonce = "hex:" NONCE32_HEX;
    run(&r, &o, 0, 1, nogen, 1);
    assert_int_equal(g_ret, HEM_ATTEST_RUNTIME);
    assert_string_equal(r.out_text, "");
    assert_null(strstr(r.err_text, "not bound"));
    tr_done(&r);
}

static void show_usage(const char *nonce, const char *needle)
{
    tr_run r;
    hem_attest_opts o;
    memset(&o, 0, sizeof o);
    o.nonce = nonce;
    o.check_firmware = true;
    run(&r, &o, 0, 0, NULL, 0);
    assert_int_equal(g_ret, HEM_ATTEST_USAGE);
    assert_int_equal((int)r.requests, 0);
    tr_expect_in(r.err_text, needle);
    tr_done(&r);
}

static void test_show_usage_and_statuses(void **state)
{
    tr_run r;
    hem_attest_opts o;
    const tr_reply busy[] = { { 409, "{}" } };
    const tr_reply se[] = { { 500, "atecc_3" } };
    (void)state;

    show_usage("hex:" "a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbd"
               "bebfc0", "32..64 bytes");
    show_usage("hex:" NONCE32_HEX NONCE32_HEX "00", "32..64 bytes");
    /* 70 bytes: the range line too, never a "longer than 65" cap line */
    show_usage("hex:" NONCE32_HEX NONCE32_HEX "000102030405", "(got 70)");
    show_usage("00", "text:00");

    memset(&o, 0, sizeof o);
    run(&r, &o, 0, 1, busy, 1);
    assert_int_equal(g_ret, HEM_TOOL_EXIT_STATE);
    tr_done(&r);
    memset(&o, 0, sizeof o);
    run(&r, &o, 0, 1, se, 1);
    assert_int_equal(g_ret, HEM_ATTEST_RUNTIME);
    tr_expect_in(r.err_text, "the secure element failed at the slot 1 key "
                             "read");
    tr_done(&r);
}

/* --- attest token --------------------------------------------------------- */

/* {"attestation": "<b64url(header)>.<b64url(payload)>.<sig>"} */
static void jws_reply(const char *header, const char *payload, char *out,
                      size_t cap)
{
    char h[512], p[1024];
    size_t hn = ehem_b64url_encode((const uint8_t *)header, strlen(header), h,
                                   sizeof h);
    size_t pn = ehem_b64url_encode((const uint8_t *)payload, strlen(payload),
                                   p, sizeof p);
    assert_int_not_equal(hn, (size_t)-1);
    assert_int_not_equal(pn, (size_t)-1);
    snprintf(out, cap, "{\"attestation\":\"%.*s.%.*s.QEFCQ0RF\"}", (int)hn, h,
             (int)pn, p);
}

static void test_token(void **state)
{
    tr_run r;
    hem_attest_opts o;
    char reply[2048], claim[128], pop_path[300];
    tr_reply rep[1];
    static const char HDR[] = "{\"alg\":\"ES256\",\"typ\":\"encedo-attest+jwt\"}";
    /* e-acute (U+00E9) and U+1F600 in UTF-8 */
    static const char PL[] = "{\"aud\":\"v\",\"label\":\"caf\xc3\xa9 "
                             "\xf0\x9f\x98\x80\"}";
    FILE *f;
    (void)state;

    jws_reply(HDR, PL, reply, sizeof reply);
    rep[0].status = 200;
    rep[0].body = reply;

    /* Device-only: exactly {nonce, aud}; one keymgmt:search login. */
    memset(&o, 0, sizeof o);
    o.aud = "v";
    o.nonce = "hex:" NONCE32_HEX;
    run(&r, &o, 1, 1, rep, 1);
    assert_int_equal(g_ret, HEM_ATTEST_OK);
    assert_string_equal(tr_path(&r, 2), ATT_PATH);
    assert_string_equal(tr_body(&r, 2),
                        "{\"nonce\":\"" NONCE32_STD "\",\"aud\":\"v\"}");
    tr_expect_in(r.out_text, "jwt: ");
    tr_expect_in(r.out_text, "\nheader: " "{\"alg\":\"ES256\",\"typ\":"
                             "\"encedo-attest+jwt\"}\n");
    tr_expect_in(r.out_text, "\npayload: {\"aud\":\"v\",\"label\":"
                             "\"caf\\u00e9 \\ud83d\\ude00\"}\n");
    assert_null(strstr(r.out_text, "nonce:"));       /* not drawn */
    tr_expect_in(r.err_text, "note: UNVERIFIED - hem-tool checks neither");
    scope_claim_of(r.fake, 1, claim, sizeof claim);
    assert_string_equal(claim, "\"keymgmt:search\"");
    assert_int_equal(g_draws, 0);
    tr_done(&r);

    /* KID --metadata --pop signature; scope keymgmt:use:KID. */
    memset(&o, 0, sizeof o);
    o.aud = "v";
    o.nonce = "hex:" NONCE32_HEX;
    o.kid = KID;
    o.metadata = true;
    o.pop = "signature";
    run(&r, &o, 1, 1, rep, 1);
    assert_int_equal(g_ret, HEM_ATTEST_OK);
    assert_string_equal(tr_body(&r, 2),
                        "{\"nonce\":\"" NONCE32_STD "\",\"aud\":\"v\","
                        "\"kid\":\"" KID "\",\"include_metadata\":true,"
                        "\"pop_args\":{}}");
    scope_claim_of(r.fake, 1, claim, sizeof claim);
    assert_string_equal(claim, "\"keymgmt:use:" KID "\"");
    tr_done(&r);

    /* --pop ecdh --pop-arg F: {verifier_eph_pub}; no --nonce: drawn. */
    snprintf(pop_path, sizeof pop_path, "%s/hem-attest-pop.bin", g_dir);
    f = fopen(pop_path, "wb");
    assert_non_null(f);
    fwrite("\x0a\x0b\x0c", 1, 3, f);
    fclose(f);
    memset(&o, 0, sizeof o);
    o.aud = "v";
    o.kid = KID;
    o.pop = "ecdh";
    o.pop_arg_path = pop_path;
    run(&r, &o, 1, 1, rep, 1);
    assert_int_equal(g_ret, HEM_ATTEST_OK);
    assert_int_equal(g_draws, 1);
    assert_string_equal(tr_body(&r, 2),
                        "{\"nonce\":\"" NONCE32_STD "\",\"aud\":\"v\","
                        "\"kid\":\"" KID "\",\"pop_args\":"
                        "{\"verifier_eph_pub\":\"CgsM\"}}");
    tr_expect_in(r.out_text, "\nnonce: " NONCE32_HEX "\n");
    tr_done(&r);
    remove(pop_path);
}

static void token_usage(hem_attest_opts *o, const char *needle)
{
    tr_run r;
    o->check_firmware = true;
    run(&r, o, 1, 0, NULL, 0);
    if (g_ret != HEM_ATTEST_USAGE) {
        fail_msg("exit %d, wanted 2 (%s): %s", g_ret, needle, r.err_text);
    }
    assert_int_equal((int)r.requests, 0);
    assert_int_equal(g_draws, 0);
    tr_expect_in(r.err_text, needle);
    tr_done(&r);
}

static void test_token_usage(void **state)
{
    hem_attest_opts o;
    char big[300], small[300];
    static uint8_t b71[71];
    char aud65[66];
    FILE *f;
    (void)state;

    snprintf(big, sizeof big, "%s/hem-attest-big.bin", g_dir);
    snprintf(small, sizeof small, "%s/hem-attest-small.bin", g_dir);
    f = fopen(big, "wb");
    assert_non_null(f);
    fwrite(b71, 1, sizeof b71, f);
    fclose(f);
    f = fopen(small, "wb");
    assert_non_null(f);
    fwrite(b71, 1, 3, f);
    fclose(f);
    memset(aud65, 'a', 65);
    aud65[65] = '\0';

#define RESET() memset(&o, 0, sizeof o); o.aud = "v"
    RESET(); o.aud = NULL;              token_usage(&o, "needs --aud AUD");
    RESET(); o.aud = aud65;             token_usage(&o, "1..64 printable");
    RESET(); o.aud = "a\x01";           token_usage(&o, "1..64 printable");
    RESET(); o.nonce = "hex:00";        token_usage(&o, "32..64 bytes");
    RESET(); o.kid = "123";             token_usage(&o, "32 hex");
    RESET(); o.metadata = true;         token_usage(&o, "need KID");
    RESET(); o.pop = "signature";       token_usage(&o, "need KID");
    RESET(); o.kid = KID; o.pop = "mac"; token_usage(&o, "signature, ecdh, kem or hpke");
    RESET(); o.kid = KID; o.pop = "signature"; o.pop_arg_path = small;
    token_usage(&o, "takes no --pop-arg");
    RESET(); o.kid = KID; o.pop = "ecdh"; token_usage(&o, "needs --pop-arg FILE");
    RESET(); o.kid = KID; o.pop = "ecdh"; o.pop_arg_path = big;
    token_usage(&o, "1..70 raw bytes");
    RESET(); o.kid = KID; o.pop_arg_path = small; token_usage(&o, "--pop-arg is");
#undef RESET
    remove(big);
    remove(small);
}

static int token_status(long status, const char *body, const char *kid,
                        char **err)
{
    tr_run r;
    hem_attest_opts o;
    const tr_reply rep[] = { { status, body } };
    memset(&o, 0, sizeof o);
    o.aud = "v";
    o.nonce = "hex:" NONCE32_HEX;
    o.kid = kid;
    if (kid != NULL) {
        o.pop = "signature";
    }
    run(&r, &o, 1, 1, rep, 1);
    assert_string_equal(r.out_text, "");
    *err = r.err_text;
    r.err_text = NULL;
    tr_done(&r);
    return g_ret;
}

static void test_token_statuses(void **state)
{
    char *err;
    (void)state;
    assert_int_equal(token_status(400, "{}", KID, &err), HEM_ATTEST_RUNTIME);
    tr_expect_in(err, "does not fit the key");
    free(err);
    assert_int_equal(token_status(403, "{}", KID, &err), HEM_ATTEST_RUNTIME);
    tr_expect_in(err, "keymgmt:use:<KID>");
    free(err);
    assert_int_equal(token_status(500, "atecc_6", NULL, &err),
                     HEM_ATTEST_RUNTIME);
    tr_expect_in(err, "the token (JWT) signing");
    free(err);
    assert_int_equal(token_status(409, "{}", NULL, &err), HEM_TOOL_EXIT_STATE);
    free(err);
}

/* REQ-TOOL-029: the escape on its own. */
static void test_ascii_escape(void **state)
{
    FILE *f = tmpfile();
    char *s;
    static const char IN[] = "a\tb\x01\xc3\xa9\xff\xe2\x82\xac\x7f";
    (void)state;
    assert_non_null(f);
    hem_attest_print_ascii(f, IN, sizeof IN - 1);
    s = tr_slurp(f, NULL);
    assert_string_equal(s, "a b\\u0001\\u00e9\\ufffd\\u20ac\\u007f");
    free(s);
    fclose(f);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_show),
        cmocka_unit_test(test_show_usage_and_statuses),
        cmocka_unit_test(test_token),
        cmocka_unit_test(test_token_usage),
        cmocka_unit_test(test_token_statuses),
        cmocka_unit_test(test_ascii_escape),
    };
    const char *tmp = getenv("TMPDIR");
    int rc;
    snprintf(g_dir, sizeof g_dir, "%s", (tmp != NULL && tmp[0] != '\0')
                                            ? tmp : ".");
    hem_tool_os_random_set_hook(fixed_random);
    rc = cmocka_run_group_tests(tests, NULL, NULL);
    hem_tool_os_random_set_hook(NULL);
    return rc;
}
