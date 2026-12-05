/*
 * test_ecdh_mac_live.c - live `ecdh` and `mac gen|verify` through
 * hem-tool-core on the configured device (hem_live.h), policy-aware.
 *
 * verifies: REQ-TOOL-056 (live: two SECP256R1 keys A and B - ecdh A
 *           --peer-kid B --hash SHA2-256 equals ecdh B --peer-kid A, 32
 *           bytes; --hkdf HKDF-SHA2-256 --info --len 42 the same both ways,
 *           42 bytes; --peer-pub of B's `keys pub --raw` equals --peer-kid
 *           B; the raw secret (no --hash / --hkdf): with the device policy
 *           raw_ecdh_enabled exit 0 and 32 bytes, equal both ways, without
 *           it exit 3 naming raw_ecdh_enabled and ECDH_RAW; a key made with
 *           --mode ECDH_RAW gives the raw secret under every policy),
 *           REQ-TOOL-057 / REQ-TOOL-058 (live: mac gen on a SHA2-256 key
 *           --raw is 32 bytes and repeatable; mac verify --mac hex: of it ->
 *           `mac: valid`, exit 0; one flipped bit -> `mac: NOT valid`, exit
 *           3; with a peer: mac gen A --peer-kid B --hash SHA2-256 equals
 *           mac gen B --peer-kid A, and mac verify on B accepts A's MAC)
 */
#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <cmocka.h>

#include "hem_live.h"
#include "ecdh_cmd.h"
#include "mac_cmd.h"

static const char MSG[] = "hem-tool live mac message";

/* ecdh KID; --raw output into buf (n returned); `want` the exit. */
static size_t ecdh(const char *kid, const char *peer_kid, const char *peer_pub,
                   const char *hash, const char *hkdf, int want, uint8_t *buf,
                   size_t cap, char **err_text)
{
    hl_run r;
    hem_ecdh_opts o;
    size_t n;
    int rc;

    hl_begin(&r, NULL, 0);
    memset(&o, 0, sizeof o);
    o.passphrase = hl_pw();
    o.kid      = kid;
    o.peer_kid = peer_kid;
    o.peer_pub = peer_pub;
    o.hash     = hash;
    o.hkdf     = hkdf;
    if (hkdf != NULL) {
        o.info = "text:ehemtest-ecdh";
        o.salt = "hex:00112233";
        o.len  = "42";
    }
    o.raw = true;
    o.out = r.out;
    o.err = r.err;
    o.check_firmware = true;
    rc = hem_ecdh_run(r.ctx, &o);
    hl_end(&r, want == 0 ? "ecdh" : "ecdh (expected refused)", rc, want);
    n = r.out_len;
    assert_true(n <= cap);
    memcpy(buf, r.out_text, n);
    if (err_text != NULL) {
        *err_text = r.err_text;
        r.err_text = NULL;
    }
    hl_done(&r);
    return n;
}

static void test_ecdh(void **state)
{
    char a[EHEM_KID_HEX_SIZE], b[EHEM_KID_HEX_SIZE], raw[EHEM_KID_HEX_SIZE];
    uint8_t z1[128], z2[128], pub[80];
    size_t n1, n2, pn;
    const char *pub_path;
    char *err = NULL;
    unsigned policy = hl_policy();
    (void)state;

    hl_keygen("SECP256R1", NULL, a);          /* ECDH,ExDSA */
    hl_keygen("SECP256R1", NULL, b);

    n1 = ecdh(a, b, NULL, "SHA2-256", NULL, 0, z1, sizeof z1, NULL);
    n2 = ecdh(b, a, NULL, "SHA2-256", NULL, 0, z2, sizeof z2, NULL);
    assert_int_equal((int)n1, 32);
    assert_int_equal((int)n2, 32);
    assert_memory_equal(z1, z2, 32);

    pn = hl_pub_raw(b, pub, sizeof pub);
    pub_path = hl_file("p256-b", pub, pn);
    n2 = ecdh(a, NULL, pub_path, "SHA2-256", NULL, 0, z2, sizeof z2, NULL);
    assert_int_equal((int)n2, 32);
    assert_memory_equal(z1, z2, 32);

    n1 = ecdh(a, b, NULL, NULL, "HKDF-SHA2-256", 0, z1, sizeof z1, NULL);
    n2 = ecdh(b, a, NULL, NULL, "HKDF-SHA2-256", 0, z2, sizeof z2, NULL);
    assert_int_equal((int)n1, 42);
    assert_int_equal((int)n2, 42);
    assert_memory_equal(z1, z2, 42);

    /* The raw shared secret: the policy decides for an ECDH key. */
    if ((policy & EHEM_POLICY_RAW_ECDH_ENABLED) != 0) {
        n1 = ecdh(a, b, NULL, NULL, NULL, 0, z1, sizeof z1, NULL);
        n2 = ecdh(b, a, NULL, NULL, NULL, 0, z2, sizeof z2, NULL);
        assert_int_equal((int)n1, 32);
        assert_memory_equal(z1, z2, 32);
        printf("  policy raw_ecdh_enabled: the raw secret, equal both ways\n");
    } else {
        n1 = ecdh(a, b, NULL, NULL, NULL, 3, z1, sizeof z1, &err);
        assert_int_equal((int)n1, 0);
        hl_expect_in(err, "raw_ecdh_enabled");
        hl_expect_in(err, "ECDH_RAW");
        free(err);
        printf("  policy without raw_ecdh_enabled: the raw secret refused, "
               "exit 3\n");
    }

    /* A key made with mode ECDH_RAW: the raw secret under every policy. */
    hl_keygen("SECP256R1", "ECDH_RAW", raw);
    n1 = ecdh(raw, b, NULL, NULL, NULL, 0, z1, sizeof z1, NULL);
    assert_int_equal((int)n1, 32);
    n2 = ecdh(raw, b, NULL, "SHA2-256", NULL, 0, z2, sizeof z2, NULL);
    assert_int_equal((int)n2, 32);
    assert_memory_not_equal(z1, z2, 32);   /* Z, not SHA-256(Z) */
}

static size_t mac_gen(const char *kid, const char *peer, const char *hash,
                      const char *msg_path, uint8_t *buf, size_t cap)
{
    hl_run r;
    hem_mac_opts o;
    size_t n;
    int rc;

    hl_begin(&r, NULL, 0);
    memset(&o, 0, sizeof o);
    o.passphrase = hl_pw();
    o.kid      = kid;
    o.peer_kid = peer;
    o.hash     = hash;
    o.in_path  = msg_path;
    o.raw = true;
    o.out = r.out;
    o.err = r.err;
    o.check_firmware = true;
    rc = hem_mac_gen_run(r.ctx, &o);
    hl_end(&r, "mac gen", rc, HEM_MAC_OK);
    n = r.out_len;
    assert_true(n <= cap);
    memcpy(buf, r.out_text, n);
    hl_done(&r);
    return n;
}

static void mac_verify(const char *kid, const char *peer, const char *hash,
                       const char *msg_path, const uint8_t *mac, size_t n,
                       int want)
{
    hl_run r;
    hem_mac_opts o;
    char arg[300];
    size_t i;
    int rc;

    assert_true(n * 2 + 5 < sizeof arg);
    strcpy(arg, "hex:");
    for (i = 0; i < n; i++) {
        snprintf(arg + 4 + 2 * i, 3, "%02x", mac[i]);
    }
    hl_begin(&r, NULL, 0);
    memset(&o, 0, sizeof o);
    o.passphrase = hl_pw();
    o.kid      = kid;
    o.peer_kid = peer;
    o.hash     = hash;
    o.in_path  = msg_path;
    o.mac      = arg;
    o.out = r.out;
    o.err = r.err;
    o.check_firmware = true;
    rc = hem_mac_verify_run(r.ctx, &o);
    hl_end(&r, want == 0 ? "mac verify" : "mac verify (expected NOT valid)",
           rc, want);
    if (want == HEM_MAC_OK) {
        hl_expect_in(r.out_text, "mac: valid");
    } else {
        hl_expect_in(r.err_text, "mac: NOT valid");
    }
    hl_done(&r);
}

static void test_mac(void **state)
{
    char k[EHEM_KID_HEX_SIZE], a[EHEM_KID_HEX_SIZE], b[EHEM_KID_HEX_SIZE];
    uint8_t m1[64], m2[64];
    size_t n1, n2;
    const char *msg = hl_file("msg", MSG, sizeof MSG - 1);
    (void)state;

    hl_keygen("SHA2-256", NULL, k);
    n1 = mac_gen(k, NULL, NULL, msg, m1, sizeof m1);
    n2 = mac_gen(k, NULL, NULL, msg, m2, sizeof m2);
    assert_int_equal((int)n1, 32);
    assert_int_equal((int)n2, 32);
    assert_memory_equal(m1, m2, 32);
    mac_verify(k, NULL, NULL, msg, m1, n1, HEM_MAC_OK);
    m1[5] ^= 0x01;
    mac_verify(k, NULL, NULL, msg, m1, n1, HEM_MAC_NOT_VALID);

    /* With a peer: the HMAC key is the ECDH shared secret - symmetric. */
    hl_keygen("SECP256R1", NULL, a);
    hl_keygen("SECP256R1", NULL, b);
    n1 = mac_gen(a, b, "SHA2-256", msg, m1, sizeof m1);
    n2 = mac_gen(b, a, "SHA2-256", msg, m2, sizeof m2);
    assert_int_equal((int)n1, 32);
    assert_memory_equal(m1, m2, 32);
    mac_verify(b, a, "SHA2-256", msg, m1, n1, HEM_MAC_OK);
    printf("  mac: stored key and ECDH peer forms, valid / NOT valid\n");
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_ecdh),
        cmocka_unit_test(test_mac),
    };

    hl_require_integration("test_ecdh_mac_live");
    return HL_RUN_GROUP(tests);
}
