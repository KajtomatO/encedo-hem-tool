/*
 * test_sign_verify_live.c - live `sign` + `verify` round trips through
 * hem-tool-core on the configured device (hem_live.h).
 *
 * verifies: REQ-TOOL-008 (live: sign with the family's default selector on
 *           ED25519, ED448, SECP256R1, SECP384R1, SECP521R1, SECP256K1 and
 *           MLDSA44 keys - base64 by default, DER for ECDSA; --p1363 --hex
 *           gives 2n bytes; --raw writes the DER bytes alone; Ed25519ctx
 *           with --sigctx),
 *           REQ-TOOL-055 (live: verify accepts each of sign's three output
 *           forms - b64:, hex: and file: - and --p1363: `signature: valid`,
 *           exit 0; one changed message byte, another --sigctx or another
 *           key: `signature: NOT valid`, exit 3)
 */
#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <cmocka.h>

#include "hem_live.h"
#include "sign.h"
#include "verify_cmd.h"

static const char MSG[]  = "hem-tool live sign/verify message";
static const char MSG2[] = "hem-tool live sign/verify messagE";

/* sign KID; the stdout bytes into out (n returned). */
static size_t do_sign(const char *kid, const char *alg, const char *msg_path,
                      const char *sigctx, bool p1363, hem_sign_format fmt,
                      char *out, size_t cap)
{
    hl_run r;
    hem_sign_opts o;
    size_t n;
    int rc;

    hl_begin(&r, NULL, 0);
    memset(&o, 0, sizeof o);
    o.passphrase = hl_pw();
    o.kid     = kid;
    o.alg     = alg;
    o.in_path = msg_path;
    o.sigctx  = sigctx;
    o.p1363   = p1363;
    o.format  = fmt;
    o.out = r.out;
    o.err = r.err;
    o.check_firmware = true;
    rc = hem_sign_run(r.ctx, &o);
    hl_end(&r, "sign", rc, HEM_SIGN_OK);
    n = r.out_len;
    assert_true(n > 0 && n < cap);
    memcpy(out, r.out_text, n);
    out[n] = '\0';
    hl_done(&r);
    return n;
}

static void do_verify(const char *kid, const char *alg, const char *sig,
                      const char *msg_path, const char *sigctx, bool p1363,
                      int want)
{
    hl_run r;
    hem_verify_opts o;
    int rc;

    hl_begin(&r, NULL, 0);
    memset(&o, 0, sizeof o);
    o.passphrase = hl_pw();
    o.kid     = kid;
    o.alg     = alg;
    o.sig     = sig;
    o.in_path = msg_path;
    o.sigctx  = sigctx;
    o.p1363   = p1363;
    o.out = r.out;
    o.err = r.err;
    o.check_firmware = true;
    rc = hem_verify_run(r.ctx, &o);
    hl_end(&r, want == 0 ? "verify" : "verify (expected NOT valid)", rc, want);
    if (want == HEM_VERIFY_OK) {
        hl_expect_in(r.out_text, "signature: valid");
    } else {
        hl_expect_in(r.err_text, "signature: NOT valid");
    }
    hl_done(&r);
}

/* Default sign (base64) -> verify b64: valid; the changed message -> 3. */
static void round_trip(const char *type, const char *mode)
{
    char kid[EHEM_KID_HEX_SIZE];
    char sig[8192], arg[8200];
    const char *m1 = hl_file("msg", MSG, sizeof MSG - 1);
    const char *m2 = hl_file("msg2", MSG2, sizeof MSG2 - 1);

    hl_keygen(type, mode, kid);
    do_sign(kid, NULL, m1, NULL, false, HEM_SIGN_OUT_B64, sig, sizeof sig);
    sig[strcspn(sig, "\r\n")] = '\0';
    snprintf(arg, sizeof arg, "b64:%s", sig);
    do_verify(kid, NULL, arg, m1, NULL, false, HEM_VERIFY_OK);
    do_verify(kid, NULL, arg, m2, NULL, false, HEM_VERIFY_NOT_VALID);
    printf("  %s: sign -> verify valid, changed message NOT valid\n", type);
}

static void test_eddsa(void **state)
{
    (void)state;
    round_trip("ED25519", NULL);
    round_trip("ED448", NULL);
}

static void test_ecdsa_curves(void **state)
{
    (void)state;
    round_trip("SECP256R1", "ExDSA");
    round_trip("SECP384R1", "ExDSA");
    round_trip("SECP521R1", "ExDSA");
    round_trip("SECP256K1", "ExDSA");
}

static void test_mldsa(void **state)
{
    (void)state;
    round_trip("MLDSA44", NULL);
}

/* The three output forms of sign, each accepted by verify. */
static void test_ecdsa_forms(void **state)
{
    char kid[EHEM_KID_HEX_SIZE], other[EHEM_KID_HEX_SIZE];
    char sig[1024], arg[1100];
    const char *m1 = hl_file("msg", MSG, sizeof MSG - 1);
    const char *der_path;
    size_t n;
    (void)state;

    hl_keygen("SECP256R1", NULL, kid);         /* default ECDH,ExDSA */
    hl_keygen("SECP256R1", "ExDSA", other);

    /* --p1363 --hex: 64 bytes = 128 hex digits; verify hex: --p1363. */
    n = do_sign(kid, NULL, m1, NULL, true, HEM_SIGN_OUT_HEX, sig, sizeof sig);
    sig[strcspn(sig, "\r\n")] = '\0';
    assert_int_equal((int)strlen(sig), 128);
    (void)n;
    snprintf(arg, sizeof arg, "hex:%s", sig);
    do_verify(kid, NULL, arg, m1, NULL, true, HEM_VERIFY_OK);

    /* --raw: the DER bytes alone (a SEQUENCE); verify file:. */
    n = do_sign(kid, "SHA256WithECDSA", m1, NULL, false, HEM_SIGN_OUT_RAW,
                sig, sizeof sig);
    assert_true(n >= 8 && n <= 72);
    assert_int_equal((unsigned char)sig[0], 0x30);
    der_path = hl_file("sig-der", sig, n);
    snprintf(arg, sizeof arg, "file:%s", der_path);
    do_verify(kid, "SHA256WithECDSA", arg, m1, NULL, false, HEM_VERIFY_OK);

    /* Another key: not valid. */
    do_verify(other, NULL, arg, m1, NULL, false, HEM_VERIFY_NOT_VALID);
}

static void test_ed25519ctx(void **state)
{
    char kid[EHEM_KID_HEX_SIZE];
    char sig[512], arg[600];
    const char *m1 = hl_file("msg", MSG, sizeof MSG - 1);
    (void)state;

    hl_keygen("ED25519", NULL, kid);
    do_sign(kid, "Ed25519ctx", m1, "ehemtest-ctx", false, HEM_SIGN_OUT_B64,
            sig, sizeof sig);
    sig[strcspn(sig, "\r\n")] = '\0';
    snprintf(arg, sizeof arg, "b64:%s", sig);
    do_verify(kid, "Ed25519ctx", arg, m1, "ehemtest-ctx", false, HEM_VERIFY_OK);
    do_verify(kid, "Ed25519ctx", arg, m1, "ehemtest-other", false,
              HEM_VERIFY_NOT_VALID);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_eddsa),
        cmocka_unit_test(test_ecdsa_curves),
        cmocka_unit_test(test_mldsa),
        cmocka_unit_test(test_ecdsa_forms),
        cmocka_unit_test(test_ed25519ctx),
    };

    hl_require_integration("test_sign_verify_live");
    return HL_RUN_GROUP(tests);
}
