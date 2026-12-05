/*
 * test_kem_live.c - live `hpke seal|open` and `xwing pub|encaps|decaps`
 * through hem-tool-core on the configured device (hem_live.h).
 *
 * verifies: REQ-TOOL-041 / REQ-TOOL-042 / REQ-TOOL-043 (live: hpke seal to
 *           a device key - SECP256R1, CURVE25519 and MLKEM768 made with
 *           --mode HPKE - writes the hem-tool-hpke-v1 envelope; hpke open
 *           of it with the same --info / --aad prints the plaintext, exit 0;
 *           another --aad -> exit 3; seal --peer-pub of the X25519 key's
 *           `keys pub --raw` bytes with --kem DHKEM-X25519, then open by the
 *           device key -> the plaintext),
 *           REQ-TOOL-044 / REQ-TOOL-045 / REQ-TOOL-046 (live: xwing pub
 *           --raw is 1216 bytes; xwing encaps prints `ct:` and `ss:`;
 *           xwing decaps of the base64 ct on stdin gives the same shared
 *           secret, --raw 32 bytes)
 */
#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <cmocka.h>

#include "hem_live.h"
#include "hpke_cmd.h"
#include "xwing_cmd.h"

static const char PT[] = "hem-tool live hpke plaintext";

/* hpke seal: the envelope (caller frees). `kid` or `peer_pub` + `kem`. */
static char *seal(const char *kid, const char *peer_pub, const char *kem,
                  const char *info, const char *aad)
{
    hl_run r;
    hem_hpke_seal_opts o;
    char *env;
    int rc;

    hl_begin(&r, PT, sizeof PT - 1);
    memset(&o, 0, sizeof o);
    o.passphrase = hl_pw();
    o.kid      = kid;
    o.peer_pub = peer_pub;
    o.kem      = kem;
    o.info     = info;
    o.aad      = aad;
    o.out = r.out;
    o.err = r.err;
    o.in  = r.in;
    o.check_firmware = true;
    rc = hem_hpke_seal_run(r.ctx, &o);
    hl_end(&r, "hpke seal", rc, HEM_HPKE_OK);
    hl_expect_in(r.out_text, "format: " HEM_HPKE_ENVELOPE_FORMAT);
    env = r.out_text;
    r.out_text = NULL;
    hl_done(&r);
    return env;
}

/* hpke open of `env`; on success the plaintext must be PT. */
static void open_env(const char *kid, const char *env, const char *info,
                     const char *aad, int want)
{
    hl_run r;
    hem_hpke_open_opts o;
    int rc;

    hl_begin(&r, env, strlen(env));
    memset(&o, 0, sizeof o);
    o.passphrase = hl_pw();
    o.kid  = kid;
    o.info = info;
    o.aad  = aad;
    o.out = r.out;
    o.err = r.err;
    o.in  = r.in;
    o.check_firmware = true;
    rc = hem_hpke_open_run(r.ctx, &o);
    hl_end(&r, want == 0 ? "hpke open" : "hpke open (expected not opened)",
           rc, want);
    if (want == HEM_HPKE_OK) {
        assert_int_equal((int)r.out_len, (int)(sizeof PT - 1));
        assert_memory_equal(r.out_text, PT, sizeof PT - 1);
    } else {
        assert_int_equal((int)r.out_len, 0);
    }
    hl_done(&r);
}

static void hpke_round_trip(const char *type)
{
    char kid[EHEM_KID_HEX_SIZE];
    char *env;

    hl_keygen(type, "HPKE", kid);
    env = seal(kid, NULL, NULL, "text:ehemtest-info", "text:ehemtest-aad");
    open_env(kid, env, "text:ehemtest-info", "text:ehemtest-aad", HEM_HPKE_OK);
    open_env(kid, env, "text:ehemtest-info", "text:ehemtest-other",
             HEM_HPKE_OPEN_NOT_OPENED);
    free(env);
    printf("  hpke %s: seal -> open OK, another aad -> 3\n", type);
}

static void test_hpke_device_keys(void **state)
{
    (void)state;
    hpke_round_trip("SECP256R1");
    hpke_round_trip("CURVE25519");
    hpke_round_trip("MLKEM768");
}

static void test_hpke_peer_pub(void **state)
{
    char kid[EHEM_KID_HEX_SIZE];
    uint8_t pub[64];
    size_t n;
    const char *path;
    char *env;
    (void)state;

    hl_keygen("CURVE25519", "HPKE", kid);
    n = hl_pub_raw(kid, pub, sizeof pub);
    assert_int_equal((int)n, 32);
    path = hl_file("x25519pub", pub, n);
    env = seal(NULL, path, "DHKEM-X25519", NULL, NULL);
    open_env(kid, env, NULL, NULL, HEM_HPKE_OK);
    free(env);
}

static void xwing_opts(hem_xwing_opts *o, hl_run *r, const char *m,
                       const char *x)
{
    memset(o, 0, sizeof *o);
    o->passphrase = hl_pw();
    o->kid        = m;
    o->x25519_kid = x;
    o->out = r->out;
    o->err = r->err;
    o->in  = r->in;
    o->check_firmware = true;
}

static void test_xwing(void **state)
{
    char m[EHEM_KID_HEX_SIZE], x[EHEM_KID_HEX_SIZE];
    char ct[2048], ss[128], line[2100];
    hl_run r;
    hem_xwing_opts o;
    uint8_t ss_dev[64];
    size_t ss_dev_len;
    int rc;
    (void)state;

    hl_keygen("MLKEM768", NULL, m);
    hl_keygen("CURVE25519", NULL, x);

    hl_begin(&r, NULL, 0);
    xwing_opts(&o, &r, m, x);
    o.raw = true;
    rc = hem_xwing_pub_run(r.ctx, &o);
    hl_end(&r, "xwing pub --raw", rc, HEM_XWING_OK);
    assert_int_equal((int)r.out_len, 1216);
    hl_done(&r);

    hl_begin(&r, NULL, 0);
    xwing_opts(&o, &r, m, x);
    rc = hem_xwing_encaps_run(r.ctx, &o);
    hl_end(&r, "xwing encaps", rc, HEM_XWING_OK);
    hl_field(r.out_text, "ct", ct, sizeof ct);
    hl_field(r.out_text, "ss", ss, sizeof ss);
    hl_done(&r);

    /* decaps of the base64 ct on stdin; --raw: 32 bytes. */
    snprintf(line, sizeof line, "%s\n", ct);
    hl_begin(&r, line, strlen(line));
    xwing_opts(&o, &r, m, x);
    o.raw = true;
    rc = hem_xwing_decaps_run(r.ctx, &o);
    hl_end(&r, "xwing decaps --raw", rc, HEM_XWING_OK);
    assert_int_equal((int)r.out_len, 32);
    ss_dev_len = r.out_len;
    memcpy(ss_dev, r.out_text, ss_dev_len);
    hl_done(&r);

    /* The same, base64: equal to encaps' ss line. */
    hl_begin(&r, line, strlen(line));
    xwing_opts(&o, &r, m, x);
    rc = hem_xwing_decaps_run(r.ctx, &o);
    hl_end(&r, "xwing decaps", rc, HEM_XWING_OK);
    r.out_text[strcspn(r.out_text, "\r\n")] = '\0';
    assert_string_equal(r.out_text, ss);
    hl_done(&r);
    (void)ss_dev;
    printf("  xwing: encaps ss == decaps ss (pub 1216 bytes)\n");
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_hpke_device_keys),
        cmocka_unit_test(test_hpke_peer_pub),
        cmocka_unit_test(test_xwing),
    };

    hl_require_integration("test_kem_live");
    return HL_RUN_GROUP(tests);
}
