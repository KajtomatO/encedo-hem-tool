/*
 * test_mac_tool.c — hem-tool `mac gen` / `mac verify` (hem-tool-core
 * mac_cmd.c) driven offline through the fake transport, with the firmware
 * 1.3.x replies shaped as the SDK's tests/unit/test_hmac.c MAC_RESP
 * (`{"mac":"BAULDA=="}`), VERIFIED_TRUE and its false / no-boolean cases.
 *
 * verifies: REQ-TOOL-057 (`mac gen KID` on stdin `abc` sends exactly {kid,
 *           msg} - no alg; `--peer-pub F --hash SHA2-512` {kid, msg, alg,
 *           pubkey}; `--peer-kid KID2 --hash SHA3-256` {kid, msg, alg,
 *           ext_kid}; stdout base64 of the MAC, --hex, --raw; --hash without
 *           a peer, a peer without --hash, both peers, --hash sha256, an
 *           empty and a 2049-byte message, --hex --raw -> 2 with zero
 *           requests; 406 -> 1 with the cause list, 400 -> 1, 409 -> 16; one
 *           login),
 *           REQ-TOOL-058 (`mac verify KID --mac b64:...` sends exactly {kid,
 *           msg, mac}; with --peer-pub F --hash SHA2-256 the alg and pubkey
 *           members follow; true -> 0 and `mac: valid`, false -> 3 (with a
 *           peer: the could-not-compute note), no boolean -> 1; a missing,
 *           unprefixed or 65-byte --mac -> 2 with zero requests; 404 -> 1
 *           naming the KID; the gen output read back by b64: / hex: / file:),
 *           REQ-TOOL-037 (a device 400 is exit 1, not 2)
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

#include "mac_cmd.h"
#include "tool_auth.h"

#define KID  "09bd0958e1499ecfd51ea62a3f49a84c"
#define KID2 "6e0ab7bd84cc1a0f2e4c90a5b3d1e7f2"
#define HASH_PATH "/api/crypto/hmac/hash"
#define VERIFY_PATH "/api/crypto/hmac/verify"

static const char MAC_RESP[] = "{\"mac\":\"BAULDA==\"}";
static const char VERIFIED_TRUE[] = "{\"verified\":true}";
static const char VERIFIED_FALSE[] = "{\"verified\":false}";
static const uint8_t PUB3[3] = { 0x0a, 0x0b, 0x0c };  /* b64 "CgsM" */

static char g_dir[256];
static int g_ret;
static char g_pub[300];

static const char *tmp_path(const char *name, char *buf, size_t cap)
{
    snprintf(buf, cap, "%s/hem-mac-%s", g_dir, name);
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

static void run(tr_run *r, hem_mac_opts *o, int verify, int login,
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
    g_ret = verify ? hem_mac_verify_run(r->ctx, o) : hem_mac_gen_run(r->ctx, o);
    tr_end(r);
}

static void test_mac_gen_bodies_and_outputs(void **state)
{
    tr_run r;
    hem_mac_opts o;
    const tr_reply resp[] = { { 200, MAC_RESP } };
    char claim[128];
    (void)state;

    /* A stored key: exactly {kid, msg}, no alg; base64 + newline. */
    memset(&o, 0, sizeof o);
    run(&r, &o, 0, 1, resp, 1, "abc", 3);
    assert_int_equal(g_ret, HEM_MAC_OK);
    assert_int_equal((int)r.requests, 3);
    assert_string_equal(tr_path(&r, 2), HASH_PATH);
    assert_string_equal(tr_body(&r, 2),
                        "{\"kid\":\"" KID "\",\"msg\":\"YWJj\"}");
    assert_string_equal(r.out_text, "BAULDA==\n");
    assert_int_equal((int)count_token_posts(r.fake), 1);
    scope_claim_of(r.fake, 1, claim, sizeof claim);
    assert_string_equal(claim, "\"keymgmt:use:" KID "\"");
    tr_done(&r);

    /* --peer-pub --hash SHA2-512: {kid, msg, alg, pubkey}; --hex. */
    memset(&o, 0, sizeof o);
    o.peer_pub = g_pub;
    o.hash = "SHA2-512";
    o.hex = true;
    run(&r, &o, 0, 1, resp, 1, "abc", 3);
    assert_int_equal(g_ret, HEM_MAC_OK);
    assert_string_equal(tr_body(&r, 2),
                        "{\"kid\":\"" KID "\",\"msg\":\"YWJj\","
                        "\"alg\":\"SHA2-512\",\"pubkey\":\"CgsM\"}");
    assert_string_equal(r.out_text, "04050b0c\n");
    tr_done(&r);

    /* --peer-kid --hash SHA3-256: {kid, msg, alg, ext_kid}; --raw. */
    memset(&o, 0, sizeof o);
    o.peer_kid = KID2;
    o.hash = "SHA3-256";
    o.raw = true;
    run(&r, &o, 0, 1, resp, 1, "abc", 3);
    assert_int_equal(g_ret, HEM_MAC_OK);
    assert_string_equal(tr_body(&r, 2),
                        "{\"kid\":\"" KID "\",\"msg\":\"YWJj\","
                        "\"alg\":\"SHA3-256\",\"ext_kid\":\"" KID2 "\"}");
    assert_int_equal((int)r.out_len, 4);
    assert_memory_equal(r.out_text, "\x04\x05\x0b\x0c", 4);
    tr_done(&r);
}

static void test_mac_verify(void **state)
{
    tr_run r;
    hem_mac_opts o;
    const tr_reply yes[] = { { 200, VERIFIED_TRUE } };
    const tr_reply no[] = { { 200, VERIFIED_FALSE } };
    const tr_reply neither[] = { { 200, "{\"verified\":1}" } };
    char path[300], spec[320];
    static const char *const forms[] = { "b64:BAULDA==", "hex:04050b0c",
                                         NULL };
    size_t i;
    (void)state;

    /* The three forms mac gen prints, each: exactly {kid, msg, mac}. */
    tmp_path("mac.bin", path, sizeof path);
    write_path(path, "\x04\x05\x0b\x0c", 4);
    snprintf(spec, sizeof spec, "file:%s", path);
    for (i = 0; i < 3; i++) {
        memset(&o, 0, sizeof o);
        o.mac = forms[i] != NULL ? forms[i] : spec;
        run(&r, &o, 1, 1, yes, 1, "abc", 3);
        assert_int_equal(g_ret, HEM_MAC_OK);
        assert_string_equal(tr_path(&r, 2), VERIFY_PATH);
        assert_string_equal(tr_body(&r, 2),
                            "{\"kid\":\"" KID "\",\"msg\":\"YWJj\","
                            "\"mac\":\"BAULDA==\"}");
        assert_string_equal(r.out_text, "mac: valid\n");
        tr_done(&r);
    }
    remove(path);

    /* With a peer: alg and pubkey members; false -> 3 with the note. */
    memset(&o, 0, sizeof o);
    o.mac = "b64:BAULDA==";
    o.peer_pub = g_pub;
    o.hash = "SHA2-256";
    run(&r, &o, 1, 1, no, 1, "abc", 3);
    assert_int_equal(g_ret, HEM_MAC_NOT_VALID);
    tr_expect_in(tr_body(&r, 2), "\"alg\":\"SHA2-256\"");
    tr_expect_in(tr_body(&r, 2), "\"pubkey\":\"CgsM\"");
    tr_expect_in(tr_body(&r, 2), "\"mac\":\"BAULDA==\"");
    assert_string_equal(r.out_text, "");
    tr_expect_in(r.err_text, "mac: NOT valid");
    tr_expect_in(r.err_text, "could not compute a MAC");
    tr_done(&r);

    /* A stored key, false: 3 without the peer note. */
    memset(&o, 0, sizeof o);
    o.mac = "b64:BAULDA==";
    run(&r, &o, 1, 1, no, 1, "abd", 3);
    assert_int_equal(g_ret, HEM_MAC_NOT_VALID);
    assert_null(strstr(r.err_text, "could not compute"));
    tr_done(&r);

    /* No boolean: 1, never 0. */
    memset(&o, 0, sizeof o);
    o.mac = "b64:BAULDA==";
    run(&r, &o, 1, 1, neither, 1, "abc", 3);
    assert_int_equal(g_ret, HEM_MAC_RUNTIME);
    assert_string_equal(r.out_text, "");
    tr_done(&r);
}

static void usage_case(hem_mac_opts *o, int verify, const void *msg,
                       size_t msg_len, const char *needle)
{
    tr_run r;
    o->check_firmware = true;     /* the local checks come first */
    run(&r, o, verify, 0, NULL, 0, msg, msg_len);
    assert_int_equal(g_ret, HEM_MAC_USAGE);
    assert_int_equal((int)r.requests, 0);
    if (needle != NULL) {
        tr_expect_in(r.err_text, needle);
    }
    tr_done(&r);
}

static void test_mac_usage(void **state)
{
    hem_mac_opts o;
    static uint8_t big[2049];
    static char mac65[2 * 65 + 8];
    size_t i;
    (void)state;

#define RESET() memset(&o, 0, sizeof o)
    /* gen */
    RESET(); o.kid = "123";               usage_case(&o, 0, "abc", 3, "32 hex");
    RESET(); o.hash = "SHA2-256";         usage_case(&o, 0, "abc", 3, "fixes its hash");
    RESET(); o.peer_kid = KID2;           usage_case(&o, 0, "abc", 3, "needs --hash H");
    RESET(); o.peer_kid = KID2; o.peer_pub = g_pub; o.hash = "SHA2-256";
    usage_case(&o, 0, "abc", 3, "one peer");
    RESET(); o.peer_kid = KID2; o.hash = "sha256";
    usage_case(&o, 0, "abc", 3, "SHA2-256, SHA2-384");
    RESET();                              usage_case(&o, 0, NULL, 0, "empty message");
    RESET();                              usage_case(&o, 0, big, sizeof big, "2048");
    RESET(); o.hex = true; o.raw = true;  usage_case(&o, 0, "abc", 3, "mutually exclusive");
    /* verify */
    RESET();                              usage_case(&o, 1, "abc", 3, "needs --mac BYTES");
    RESET(); o.mac = "mac.txt";           usage_case(&o, 1, "abc", 3, "--mac b64:");
    memcpy(mac65, "hex:", 4);
    for (i = 0; i < 130; i++) {
        mac65[4 + i] = 'a';
    }
    mac65[134] = '\0';
    RESET(); o.mac = mac65;               usage_case(&o, 1, "abc", 3, "longer than 64");
    RESET(); o.mac = "b64:BAULDA=="; o.hash = "SHA2-256";
    usage_case(&o, 1, "abc", 3, "fixes its hash");
    RESET(); o.mac = "b64:BAULDA==";      usage_case(&o, 1, NULL, 0, "empty message");
#undef RESET
}

static int status_case(int verify, long status, char **err)
{
    tr_run r;
    hem_mac_opts o;
    const tr_reply rep[] = { { status, "{}" } };
    int ret;
    memset(&o, 0, sizeof o);
    if (verify) {
        o.mac = "b64:BAULDA==";
    }
    run(&r, &o, verify, 1, rep, 1, "abc", 3);
    ret = g_ret;
    assert_string_equal(r.out_text, "");
    *err = r.err_text;
    r.err_text = NULL;
    tr_done(&r);
    return ret;
}

static void test_mac_statuses(void **state)
{
    char *err;
    (void)state;
    /* gen: every operation failure is the device's 406 */
    assert_int_equal(status_case(0, 406, &err), HEM_MAC_RUNTIME);
    tr_expect_in(err, "is not an HMAC key (AES and SHA1 keys are not)");
    tr_expect_in(err, "keys pub " KID);
    free(err);
    assert_int_equal(status_case(0, 400, &err), HEM_MAC_RUNTIME);   /* not 2 */
    tr_expect_in(err, "the device rejected the request");
    free(err);
    assert_int_equal(status_case(0, 409, &err), HEM_TOOL_EXIT_STATE);
    free(err);
    /* verify: 404 for a missing / non-HMAC key */
    assert_int_equal(status_case(1, 404, &err), HEM_MAC_RUNTIME);
    tr_expect_in(err, "key not found or not an HMAC key: " KID);
    free(err);
    assert_int_equal(status_case(1, 400, &err), HEM_MAC_RUNTIME);
    free(err);
    assert_int_equal(status_case(1, 409, &err), HEM_TOOL_EXIT_STATE);
    free(err);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_mac_gen_bodies_and_outputs),
        cmocka_unit_test(test_mac_verify),
        cmocka_unit_test(test_mac_usage),
        cmocka_unit_test(test_mac_statuses),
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
