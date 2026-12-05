/*
 * test_ecdh_tool.c — hem-tool `ecdh KID` (hem-tool-core ecdh_cmd.c) driven
 * offline through the fake transport, with the firmware 1.3.x replies
 * shaped as the SDK's tests/unit/test_ecdh.c ECDH_RESP
 * (`{"ecdh":"BAULDA==","junk":1}`) and test_ecdh_hkdf.c's `{"hkdf":[...]}`.
 *
 * verifies: REQ-TOOL-056 (`--peer-kid KID2` sends exactly {kid, ext_kid};
 *           `--peer-pub F --hash SHA3-256` {kid, pubkey, alg}; `--peer-pub F
 *           --hkdf HKDF-SHA2-384 --salt hex:00 --info text:app --len 16` the
 *           one-item hkdf_args body; stdout the base64 of the scripted bytes,
 *           --hex, --raw, --out; a 403 without --hash / --hkdf -> 3 with the
 *           raw-secret message, the same 403 with --hash -> 1; every usage
 *           case -> 2 with zero requests; --len 16 / 128 and --info
 *           text:encedo are sent; 400 -> 1 with the hint, 404 -> 1 naming
 *           KID and KID2, 406 -> 1, 409 -> 16; one login),
 *           REQ-TOOL-037 (a device 400 is exit 1, not 2),
 *           REQ-TOOL-038 (the secret: new file only, 0600, the terminal
 *           warning, no secret on stderr),
 *           REQ-TOOL-040 (--info app refused naming text:app)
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
#endif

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

#include "ecdh_cmd.h"
#include "secret_out.h"
#include "tool_auth.h"

#define KID  "09bd0958e1499ecfd51ea62a3f49a84c"
#define KID2 "6e0ab7bd84cc1a0f2e4c90a5b3d1e7f2"
#define ECDH_PATH "/api/crypto/ecdh"

/* test_ecdh.c ECDH_RESP: the bytes 04 05 0b 0c, and a member the SDK
 * ignores. */
static const char ECDH_RESP[] = "{\"ecdh\":\"BAULDA==\",\"junk\":1}";
static const uint8_t PUB3[3] = { 1, 2, 3 };       /* b64 "AQID" */

static char g_dir[256];
static int g_ret;
static char g_pub[300];                           /* a 3-byte --peer-pub */

static const char *tmp_path(const char *name, char *buf, size_t cap)
{
    snprintf(buf, cap, "%s/hem-ecdh-%s", g_dir, name);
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

static char *b64_of(const uint8_t *p, size_t n)
{
    size_t cap = ehem_b64_std_encoded_len(n) + 1;
    char *s = malloc(cap);
    assert_non_null(s);
    assert_int_not_equal(ehem_b64_std_encode(p, n, s, cap), (size_t)-1);
    return s;
}

static void fill(uint8_t *p, size_t n, uint8_t seed)
{
    size_t i;
    for (i = 0; i < n; i++) {
        p[i] = (uint8_t)(seed + i * 13u);
    }
}

/* {"hkdf":["<n pattern bytes>"]} */
static void hkdf_reply(size_t n, char *reply, size_t cap)
{
    uint8_t okm[128];
    char *b;
    fill(okm, n, 0x21);
    b = b64_of(okm, n);
    snprintf(reply, cap, "{\"hkdf\":[\"%s\"]}", b);
    free(b);
}

static void run(tr_run *r, hem_ecdh_opts *o, int login,
                const tr_reply *replies, size_t n)
{
    tr_begin(r, login, replies, n, NULL, 0);
    if (o->passphrase == NULL && !o->mobile) {
        o->passphrase = EJWT_FX_PASSPHRASE;
    }
    if (o->kid == NULL) {
        o->kid = KID;
    }
    o->out = r->out;
    o->err = r->err;
    g_ret = hem_ecdh_run(r->ctx, o);
    tr_end(r);
}

static void test_ecdh_bodies_and_outputs(void **state)
{
    tr_run r;
    hem_ecdh_opts o;
    const tr_reply resp[] = { { 200, ECDH_RESP } };
    char hreply[256], claim[128], *want;
    tr_reply hk[1];
    uint8_t okm[128];
    (void)state;

    /* --peer-kid, raw: exactly {kid, ext_kid}; base64 + newline. */
    memset(&o, 0, sizeof o);
    o.peer_kid = KID2;
    run(&r, &o, 1, resp, 1);
    assert_int_equal(g_ret, HEM_ECDH_OK);
    assert_int_equal((int)r.requests, 3);
    assert_string_equal(tr_path(&r, 2), ECDH_PATH);
    assert_string_equal(tr_body(&r, 2), "{\"kid\":\"" KID "\",\"ext_kid\":\""
                                        KID2 "\"}");
    assert_string_equal(r.out_text, "BAULDA==\n");
    assert_null(strstr(r.err_text, "BAULDA"));     /* no secret on stderr */
    assert_int_equal((int)count_token_posts(r.fake), 1);
    scope_claim_of(r.fake, 1, claim, sizeof claim);
    assert_string_equal(claim, "\"keymgmt:use:" KID "\"");
    tr_done(&r);

    /* --peer-pub F --hash SHA3-256: {kid, pubkey, alg}; --hex. */
    memset(&o, 0, sizeof o);
    o.peer_pub = g_pub;
    o.hash = "SHA3-256";
    o.hex = true;
    run(&r, &o, 1, resp, 1);
    assert_int_equal(g_ret, HEM_ECDH_OK);
    assert_string_equal(tr_body(&r, 2), "{\"kid\":\"" KID "\",\"pubkey\":"
                                        "\"AQID\",\"alg\":\"SHA3-256\"}");
    assert_string_equal(r.out_text, "04050b0c\n");
    tr_done(&r);

    /* --hkdf HKDF-SHA2-384 --salt hex:00 --info text:app --len 16: the
     * one-item body; --raw: exactly the 16 bytes. */
    hkdf_reply(16, hreply, sizeof hreply);
    hk[0].status = 200;
    hk[0].body = hreply;
    memset(&o, 0, sizeof o);
    o.peer_pub = g_pub;
    o.hkdf = "HKDF-SHA2-384";
    o.salt = "hex:00";
    o.info = "text:app";
    o.len = "16";
    o.raw = true;
    run(&r, &o, 1, hk, 1);
    assert_int_equal(g_ret, HEM_ECDH_OK);
    assert_string_equal(tr_body(&r, 2),
                        "{\"kid\":\"" KID "\",\"pubkey\":\"AQID\","
                        "\"alg\":\"HKDF-SHA2-384\",\"hkdf_args\":["
                        "{\"hkdf_salt\":\"AA==\",\"hkdf_ctx\":\"YXBw\","
                        "\"hkdf_len\":16}]}");
    fill(okm, 16, 0x21);
    assert_int_equal((int)r.out_len, 16);
    assert_memory_equal(r.out_text, okm, 16);
    tr_done(&r);

    /* The boundaries: --len 128, --info "encedo" (not the reserved
     * prefix); the HKDF default length (no --len) sends no hkdf_len. */
    hkdf_reply(128, hreply, sizeof hreply);
    memset(&o, 0, sizeof o);
    o.peer_kid = KID2;
    o.hkdf = "HKDF-SHA2-256";
    o.info = "text:encedo";
    o.len = "128";
    run(&r, &o, 1, hk, 1);
    assert_int_equal(g_ret, HEM_ECDH_OK);
    tr_expect_in(tr_body(&r, 2), "\"hkdf_len\":128");
    tr_expect_in(tr_body(&r, 2), "\"hkdf_ctx\":\"ZW5jZWRv\"");
    fill(okm, 128, 0x21);
    want = b64_of(okm, 128);
    assert_memory_equal(r.out_text, want, strlen(want));
    free(want);
    tr_done(&r);
    hkdf_reply(32, hreply, sizeof hreply);
    memset(&o, 0, sizeof o);
    o.peer_kid = KID2;
    o.hkdf = "HKDF-SHA2-256";
    run(&r, &o, 1, hk, 1);
    assert_int_equal(g_ret, HEM_ECDH_OK);
    assert_string_equal(tr_body(&r, 2),
                        "{\"kid\":\"" KID "\",\"ext_kid\":\"" KID2 "\","
                        "\"alg\":\"HKDF-SHA2-256\",\"hkdf_args\":[{}]}");
    tr_done(&r);
}

static int tty_yes(FILE *f) { (void)f; return 1; }

static void test_ecdh_secret_output(void **state)
{
    tr_run r;
    hem_ecdh_opts o;
    const tr_reply resp[] = { { 200, ECDH_RESP } };
    char path[300];
    uint8_t got[16];
    FILE *f;
    size_t n;
    (void)state;

    tmp_path("z.bin", path, sizeof path);
    remove(path);
    memset(&o, 0, sizeof o);
    o.peer_kid = KID2;
    o.out_path = path;
#ifndef _WIN32
    {
        mode_t old = umask(0);
        run(&r, &o, 1, resp, 1);
        umask(old);
    }
    {
        struct stat st;
        assert_int_equal(stat(path, &st), 0);
        assert_int_equal((int)(st.st_mode & 0777), 0600);
    }
#else
    run(&r, &o, 1, resp, 1);
#endif
    assert_int_equal(g_ret, HEM_ECDH_OK);
    assert_int_equal((int)r.out_len, 0);
    tr_done(&r);
    f = fopen(path, "rb");
    assert_non_null(f);
    n = fread(got, 1, sizeof got, f);
    fclose(f);
    assert_int_equal((int)n, 4);
    assert_memory_equal(got, "\x04\x05\x0b\x0c", 4);

    /* the same path again: 2 with zero requests */
    memset(&o, 0, sizeof o);
    o.peer_kid = KID2;
    o.out_path = path;
    run(&r, &o, 0, NULL, 0);
    assert_int_equal(g_ret, HEM_ECDH_USAGE);
    assert_int_equal((int)r.requests, 0);
    tr_expect_in(r.err_text, "new file only");
    tr_done(&r);
    remove(path);

    /* a terminal: the warning names what is printed */
    memset(&o, 0, sizeof o);
    o.peer_kid = KID2;
    hem_secret_set_tty_hook(tty_yes);
    run(&r, &o, 1, resp, 1);
    hem_secret_set_tty_hook(NULL);
    assert_int_equal(g_ret, HEM_ECDH_OK);
    tr_expect_in(r.err_text, "warning: the shared secret is secret key "
                             "material");
    tr_done(&r);
}

static void test_ecdh_raw_refused(void **state)
{
    tr_run r;
    hem_ecdh_opts o;
    const tr_reply denied[] = { { 403, "{}" } };
    (void)state;

    /* No --hash / --hkdf: the device's raw-secret rule - exit 3. */
    memset(&o, 0, sizeof o);
    o.peer_pub = g_pub;
    run(&r, &o, 1, denied, 1);
    assert_int_equal(g_ret, HEM_ECDH_RAW_REFUSED);
    assert_string_equal(r.out_text, "");
    tr_expect_in(r.err_text, "the device refused the raw shared secret: its "
                             "policy lacks raw_ecdh_enabled and the key lacks "
                             "mode ECDH_RAW - use --hash or --hkdf, or a key "
                             "made with --mode ECDH_RAW");
    tr_done(&r);

    /* The same 403 to a hashed request: a refusal, exit 1. */
    memset(&o, 0, sizeof o);
    o.peer_pub = g_pub;
    o.hash = "SHA2-256";
    run(&r, &o, 1, denied, 1);
    assert_int_equal(g_ret, HEM_ECDH_RUNTIME);
    assert_null(strstr(r.err_text, "raw shared secret"));
    tr_done(&r);
}

static void usage_case(hem_ecdh_opts *o, const char *needle)
{
    tr_run r;
    o->check_firmware = true;     /* the local checks come first */
    run(&r, o, 0, NULL, 0);
    assert_int_equal(g_ret, HEM_ECDH_USAGE);
    assert_int_equal((int)r.requests, 0);
    if (needle != NULL) {
        tr_expect_in(r.err_text, needle);
    }
    tr_done(&r);
}

static void test_ecdh_usage(void **state)
{
    hem_ecdh_opts o;
    char empty[300], big[300], existing[300];
    static uint8_t blob[68];
    (void)state;

    tmp_path("empty.pub", empty, sizeof empty);
    write_path(empty, NULL, 0);
    tmp_path("big.pub", big, sizeof big);
    write_path(big, blob, sizeof blob);
    tmp_path("exists.bin", existing, sizeof existing);
    write_path(existing, "x", 1);

#define RESET() memset(&o, 0, sizeof o)
    RESET(); o.peer_kid = KID2; o.kid = "123";      usage_case(&o, "32 hex");
    RESET();                                        usage_case(&o, "needs the peer");
    RESET(); o.peer_kid = KID2; o.peer_pub = g_pub; usage_case(&o, "one peer");
    RESET(); o.peer_kid = "zz";                     usage_case(&o, "--peer-kid is a key id");
    RESET(); o.peer_pub = empty;                    usage_case(&o, "1..67 bytes");
    RESET(); o.peer_pub = big;                      usage_case(&o, "1..67 bytes");
    RESET(); o.peer_pub = "/nonexistent/x.pub";     usage_case(&o, "cannot read");
    RESET(); o.peer_kid = KID2; o.hash = "sha256";  usage_case(&o, "SHA2-256, SHA2-384");
    RESET(); o.peer_kid = KID2; o.hkdf = "HKDF-SHA3-256";
    usage_case(&o, "HKDF-SHA2-256, HKDF-SHA2-384");
    RESET(); o.peer_kid = KID2; o.hash = "SHA2-256"; o.hkdf = "HKDF-SHA2-256";
    usage_case(&o, "mutually exclusive");
    RESET(); o.peer_kid = KID2; o.salt = "hex:00";  usage_case(&o, "need --hkdf");
    RESET(); o.peer_kid = KID2; o.info = "text:x";  usage_case(&o, "need --hkdf");
    RESET(); o.peer_kid = KID2; o.len = "32";       usage_case(&o, "need --hkdf");
    RESET(); o.peer_kid = KID2; o.hkdf = "HKDF-SHA2-256"; o.len = "15";
    usage_case(&o, "16..128");
    RESET(); o.peer_kid = KID2; o.hkdf = "HKDF-SHA2-256"; o.len = "129";
    usage_case(&o, "16..128");
    RESET(); o.peer_kid = KID2; o.hkdf = "HKDF-SHA2-256"; o.info = "text:encedo-x";
    usage_case(&o, "encedo-");
    RESET(); o.peer_kid = KID2; o.hkdf = "HKDF-SHA2-256"; o.info = "app";
    usage_case(&o, "text:app");
    RESET(); o.peer_kid = KID2; o.hex = true; o.raw = true;
    usage_case(&o, "mutually exclusive");
    RESET(); o.peer_kid = KID2; o.out_path = existing;
    usage_case(&o, "new file only");
#undef RESET
    remove(empty);
    remove(big);
    remove(existing);
}

static int status_case(long status, const char *peer_kid, char **err)
{
    tr_run r;
    hem_ecdh_opts o;
    const tr_reply rep[] = { { status, "{}" } };
    int ret;
    memset(&o, 0, sizeof o);
    o.peer_kid = peer_kid;
    o.peer_pub = peer_kid == NULL ? g_pub : NULL;
    o.hash = "SHA2-256";
    run(&r, &o, 1, rep, 1);
    ret = g_ret;
    assert_string_equal(r.out_text, "");
    *err = r.err_text;
    r.err_text = NULL;
    tr_done(&r);
    return ret;
}

static void test_ecdh_statuses(void **state)
{
    char *err;
    (void)state;
    assert_int_equal(status_case(400, NULL, &err), HEM_ECDH_RUNTIME);
    tr_expect_in(err, "not an ECDH private key");
    tr_expect_in(err, "the device rejected the request");
    free(err);
    assert_int_equal(status_case(404, KID2, &err), HEM_ECDH_RUNTIME);
    tr_expect_in(err, "key not found: " KID " or the peer " KID2);
    free(err);
    assert_int_equal(status_case(404, NULL, &err), HEM_ECDH_RUNTIME);
    tr_expect_in(err, "key not found: " KID "\n");
    free(err);
    assert_int_equal(status_case(406, NULL, &err), HEM_ECDH_RUNTIME);
    free(err);
    assert_int_equal(status_case(409, NULL, &err), HEM_TOOL_EXIT_STATE);
    free(err);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_ecdh_bodies_and_outputs),
        cmocka_unit_test(test_ecdh_secret_output),
        cmocka_unit_test(test_ecdh_raw_refused),
        cmocka_unit_test(test_ecdh_usage),
        cmocka_unit_test(test_ecdh_statuses),
    };
    const char *tmp = getenv("TMPDIR");
    int rc;
    snprintf(g_dir, sizeof g_dir, "%s", (tmp != NULL && tmp[0] != '\0')
                                            ? tmp : ".");
    tmp_path("peer.pub", g_pub, sizeof g_pub);
    write_path(g_pub, PUB3, sizeof PUB3);
    rc = cmocka_run_group_tests(tests, NULL, NULL);
    remove(g_pub);
    return rc;
}
