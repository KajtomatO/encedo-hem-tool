/*
 * test_keys_import.c - hem-tool `keys import TYPE` (hem-tool-core
 * keys_import.c) driven offline through the fake transport, with the
 * firmware 1.3.x replies shaped as the SDK's tests/unit/test_keymgmt.c
 * import tests ({"kid"}; empty error bodies).
 *
 * verifies: REQ-TOOL-066 (stdin bytes -> exactly {type, label, pubkey} on
 *           POST /api/keymgmt/import with one keymgmt:imp login, the KID on
 *           stdout; --in FILE, --mode ECDH,ExDSA and --descr add mode and
 *           descr in the SDK's order; a 2592-byte key is sent; no TYPE, no
 *           --label, --mode HPKE / ECDH_RAW / ECDH_RAW,ExDSA, an empty input,
 *           2593 bytes, a 65-character label, an unreadable --in -> 2 with
 *           zero requests; 409 -> 16 with the same-key hint; 400 -> 1 (not
 *           2) naming the causes; 406 -> 1),
 *           REQ-TOOL-037 (a device 400 is exit 1)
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
#include "ehem/keymgmt.h"
#include "proto_auth.h"
#include "ejwt.h"
#include "transport.h"
#include "fake_transport.h"
#include "fixtures/ejwt_login_vector.h"
#include "scope_claim.h"
#include "tool_run.h"

#include "keys.h"
#include "tool_auth.h"

#define NEW_KID "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
#define IMPORT_PATH "/api/keymgmt/import"

static int g_ret;
static char g_dir[256];

static void run(tr_run *r, hem_keys_import_opts *o, int login,
                const tr_reply *replies, size_t n, const void *in,
                size_t in_len)
{
    tr_begin(r, login, replies, n, in, in_len);
    if (o->passphrase == NULL && !o->mobile) {
        o->passphrase = EJWT_FX_PASSPHRASE;
    }
    if (o->type == NULL) {
        o->type = "CURVE25519";
    }
    o->out = r->out;
    o->err = r->err;
    o->in = r->in;
    g_ret = hem_keys_import_run(r->ctx, o);
    tr_end(r);
}

static void test_import_bodies(void **state)
{
    tr_run r;
    hem_keys_import_opts o;
    const tr_reply ok[] = { { 200, "{\"kid\":\"" NEW_KID "\"}" } };
    static uint8_t big[EHEM_KEY_PUBKEY_MAX];
    char claim[128], path[300];
    FILE *f;
    (void)state;

    memset(&o, 0, sizeof o);
    o.label = "peer";
    run(&r, &o, 1, ok, 1, "\x01\x02\x03", 3);
    assert_int_equal(g_ret, HEM_KEYS_OK);
    assert_int_equal((int)r.requests, 3);
    assert_string_equal(tr_path(&r, 2), IMPORT_PATH);
    assert_string_equal(tr_body(&r, 2),
                        "{\"type\":\"CURVE25519\",\"label\":\"peer\","
                        "\"pubkey\":\"AQID\"}");
    assert_string_equal(r.out_text, NEW_KID "\n");
    assert_int_equal((int)count_token_posts(r.fake), 1);
    scope_claim_of(r.fake, 1, claim, sizeof claim);
    assert_string_equal(claim, "\"keymgmt:imp\"");
    tr_done(&r);

    /* --in FILE + --mode + --descr. */
    snprintf(path, sizeof path, "%s/hem-import-pub.bin", g_dir);
    f = fopen(path, "wb");
    assert_non_null(f);
    fwrite("\x01\x02\x03", 1, 3, f);
    fclose(f);
    memset(&o, 0, sizeof o);
    o.type = "SECP256R1";
    o.label = "peer p256";
    o.mode = "ECDH,ExDSA";
    o.descr = "abc";
    o.in_path = path;
    run(&r, &o, 1, ok, 1, NULL, 0);
    assert_int_equal(g_ret, HEM_KEYS_OK);
    assert_string_equal(tr_body(&r, 2),
                        "{\"type\":\"SECP256R1\",\"label\":\"peer p256\","
                        "\"pubkey\":\"AQID\",\"mode\":\"ECDH,ExDSA\","
                        "\"descr\":\"YWJj\"}");
    tr_done(&r);
    remove(path);

    /* The largest key (2592 bytes, ML-DSA-87) is sent. */
    memset(&o, 0, sizeof o);
    o.type = "MLDSA87";
    o.label = "pq";
    run(&r, &o, 1, ok, 1, big, sizeof big);
    assert_int_equal(g_ret, HEM_KEYS_OK);
    assert_int_equal((int)r.requests, 3);
    tr_done(&r);
}

static void usage_case(hem_keys_import_opts *o, const void *in, size_t in_len,
                       const char *needle)
{
    tr_run r;
    o->check_firmware = true;
    run(&r, o, 0, NULL, 0, in, in_len);
    if (g_ret != HEM_KEYS_USAGE) {
        fail_msg("exit %d, wanted 2 (%s): %s", g_ret, needle, r.err_text);
    }
    assert_int_equal((int)r.requests, 0);
    tr_expect_in(r.err_text, needle);
    tr_done(&r);
}

static void test_import_usage(void **state)
{
    hem_keys_import_opts o;
    static uint8_t big[EHEM_KEY_PUBKEY_MAX + 1];
    char label65[66], missing[300];
    (void)state;

    memset(label65, 'l', 65);
    label65[65] = '\0';
    snprintf(missing, sizeof missing, "%s/hem-import-no-such/pub.bin", g_dir);

#define RESET() memset(&o, 0, sizeof o); o.label = "peer"
    RESET(); o.type = "";               usage_case(&o, "\x01", 1, "needs the key's TYPE");
    RESET(); o.label = NULL;            usage_case(&o, "\x01", 1, "needs --label");
    RESET(); o.mode = "HPKE";           usage_case(&o, "\x01", 1, "refuses HPKE and ECDH_RAW");
    RESET(); o.mode = "ECDH_RAW";       usage_case(&o, "\x01", 1, "refuses HPKE and ECDH_RAW");
    RESET(); o.mode = "ECDH_RAW,ExDSA"; usage_case(&o, "\x01", 1, "refuses HPKE and ECDH_RAW");
    RESET();                            usage_case(&o, NULL, 0, "1..2592 raw bytes");
    RESET();                            usage_case(&o, big, sizeof big, "1..2592 raw bytes");
    RESET(); o.label = label65;         usage_case(&o, "\x01", 1, "label");
    RESET(); o.in_path = missing;       usage_case(&o, NULL, 0, "cannot read");
#undef RESET
}

static int status_case(long status, char **err)
{
    tr_run r;
    hem_keys_import_opts o;
    const tr_reply rep[] = { { status, "{}" } };
    memset(&o, 0, sizeof o);
    o.label = "peer";
    run(&r, &o, 1, rep, 1, "\x01\x02\x03", 3);
    assert_string_equal(r.out_text, "");
    *err = r.err_text;
    r.err_text = NULL;
    tr_done(&r);
    return g_ret;
}

static void test_import_statuses(void **state)
{
    char *err;
    (void)state;
    assert_int_equal(status_case(409, &err), HEM_TOOL_EXIT_STATE);
    tr_expect_in(err, "may already be stored");
    tr_expect_in(err, "SHA-1");
    free(err);
    assert_int_equal(status_case(400, &err), HEM_KEYS_RUNTIME);   /* not 2 */
    tr_expect_in(err, "the device refused the key");
    free(err);
    assert_int_equal(status_case(406, &err), HEM_KEYS_RUNTIME);
    free(err);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_import_bodies),
        cmocka_unit_test(test_import_usage),
        cmocka_unit_test(test_import_statuses),
    };
    const char *tmp = getenv("TMPDIR");
    snprintf(g_dir, sizeof g_dir, "%s", (tmp != NULL && tmp[0] != '\0')
                                            ? tmp : ".");
    return cmocka_run_group_tests(tests, NULL, NULL);
}
