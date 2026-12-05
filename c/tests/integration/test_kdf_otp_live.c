/*
 * test_kdf_otp_live.c - live `kdf` and `otp code|verify|derive` through
 * hem-tool-core on the configured device (hem_live.h).
 *
 * verifies: REQ-TOOL-047 (live: kdf on a SHA2-256 key - HKDF --len 32 --raw
 *           gives 32 bytes, the same again for equal inputs, other bytes
 *           for another --info; SP800-108 --len 48 gives 48 bytes),
 *           REQ-TOOL-048 / REQ-TOOL-049 (live: on a SHA1 key, otp code
 *           --counter 7 prints 6 digits; otp verify --counter 7 of that code
 *           -> `step: 7`, exit 0; with --last-step 7 -> exit 4 (a replay);
 *           a wrong code -> exit 3; TOTP: otp code --time T --period 30
 *           --digits 8 and otp verify --time T of it -> exit 0),
 *           REQ-TOOL-050 (live: otp derive from an HMAC SHA2-256 parent with
 *           --salt prints a new kid; the same derivation again -> exit 16)
 */
#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <cmocka.h>

#include "hem_live.h"
#include "kdf_cmd.h"
#include "otp_cmd.h"

static size_t kdf(const char *kid, const char *alg, const char *len,
                  const char *info, uint8_t *buf, size_t cap)
{
    hl_run r;
    hem_kdf_opts o;
    size_t n;
    int rc;

    hl_begin(&r, NULL, 0);
    memset(&o, 0, sizeof o);
    o.passphrase = hl_pw();
    o.kid  = kid;
    o.alg  = alg;
    o.len  = len;
    o.info = info;
    o.raw  = true;
    o.out = r.out;
    o.err = r.err;
    o.check_firmware = true;
    rc = hem_kdf_run(r.ctx, &o);
    hl_end(&r, "kdf", rc, HEM_KDF_OK);
    n = r.out_len;
    assert_true(n <= cap);
    memcpy(buf, r.out_text, n);
    hl_done(&r);
    return n;
}

static void test_kdf(void **state)
{
    char kid[EHEM_KID_HEX_SIZE];
    uint8_t a[128], b[128], c[128];
    (void)state;

    hl_keygen("SHA2-256", NULL, kid);
    assert_int_equal((int)kdf(kid, NULL, "32", "text:ehemtest-a", a, sizeof a), 32);
    assert_int_equal((int)kdf(kid, "HKDF", "32", "text:ehemtest-a", b, sizeof b), 32);
    assert_memory_equal(a, b, 32);
    assert_int_equal((int)kdf(kid, NULL, "32", "text:ehemtest-b", c, sizeof c), 32);
    assert_memory_not_equal(a, c, 32);
    assert_int_equal((int)kdf(kid, "SP800-108", "48", "text:ehemtest-a", c,
                              sizeof c), 48);
    printf("  kdf: HKDF repeatable, info-dependent; SP800-108 48 bytes\n");
}

static void otp_opts(hem_otp_opts *o, hl_run *r, const char *kid)
{
    memset(o, 0, sizeof *o);
    o->passphrase = hl_pw();
    o->kid = kid;
    o->out = r->out;
    o->err = r->err;
    o->in  = r->in;
    o->check_firmware = true;
}

static void otp_code(const char *kid, const char *counter, const char *t,
                     const char *digits, char *code, size_t cap)
{
    hl_run r;
    hem_otp_opts o;
    int rc;

    hl_begin(&r, NULL, 0);
    otp_opts(&o, &r, kid);
    o.counter = counter;
    o.time    = t;
    o.period  = t != NULL ? "30" : NULL;
    o.digits  = digits;
    rc = hem_otp_code_run(r.ctx, &o);
    hl_end(&r, "otp code", rc, HEM_OTP_OK);
    hl_first_line(r.out_text, code, cap);
    hl_done(&r);
}

static void otp_verify(const char *kid, const char *counter, const char *t,
                       const char *digits, const char *last, const char *code,
                       int want)
{
    hl_run r;
    hem_otp_opts o;
    char line[32];
    int rc;

    snprintf(line, sizeof line, "%s\n", code);
    hl_begin(&r, line, strlen(line));
    otp_opts(&o, &r, kid);
    o.counter   = counter;
    o.time      = t;
    o.period    = t != NULL ? "30" : NULL;
    o.digits    = digits;
    o.last_step = last;
    o.window    = "0";
    rc = hem_otp_verify_run(r.ctx, &o);
    hl_end(&r, "otp verify", rc, want);
    if (want == HEM_OTP_OK) {
        hl_expect_in(r.out_text, "step: ");
        if (counter != NULL) {
            char exp[40];
            snprintf(exp, sizeof exp, "step: %s", counter);
            hl_expect_in(r.out_text, exp);
        }
    }
    hl_done(&r);
}

static void test_otp(void **state)
{
    char kid[EHEM_KID_HEX_SIZE];
    char code[16], wrong[16], tcode[16];
    (void)state;

    hl_keygen("SHA1", NULL, kid);

    /* HOTP. */
    otp_code(kid, "7", NULL, NULL, code, sizeof code);
    assert_int_equal((int)strlen(code), 6);
    otp_verify(kid, "7", NULL, NULL, NULL, code, HEM_OTP_OK);
    otp_verify(kid, "7", NULL, NULL, "7", code, HEM_OTP_VERIFY_EXIT_REPLAY);
    snprintf(wrong, sizeof wrong, "%06d", (atoi(code) + 1) % 1000000);
    otp_verify(kid, "7", NULL, NULL, NULL, wrong, HEM_OTP_VERIFY_EXIT_MISMATCH);

    /* TOTP at a fixed time, 8 digits. */
    otp_code(kid, NULL, "1700000000", "8", tcode, sizeof tcode);
    assert_int_equal((int)strlen(tcode), 8);
    otp_verify(kid, NULL, "1700000000", "8", NULL, tcode, HEM_OTP_OK);
    printf("  otp: HOTP valid / replay 4 / wrong 3; TOTP 8 digits valid\n");
}

static int otp_derive(const char *parent, const char *label, char *kid_out)
{
    hl_run r;
    hem_otp_derive_opts o;
    int rc;

    hl_begin(&r, NULL, 0);
    memset(&o, 0, sizeof o);
    o.passphrase = hl_pw();
    o.kid   = parent;
    o.label = label;
    o.salt  = "text:ehemtest-otp-salt";
    o.out = r.out;
    o.err = r.err;
    o.check_firmware = true;
    rc = hem_otp_derive_run(r.ctx, &o);
    if (kid_out != NULL) {
        hl_end(&r, "otp derive", rc, HEM_OTP_OK);
        hl_first_line(r.out_text, kid_out, EHEM_KID_HEX_SIZE);
        ehem_test_track(&hl_g.reg, kid_out);
    } else {
        if (rc == HEM_OTP_OK) {
            /* The device unexpectedly derived again: track the child key
             * before the test fails, so the teardown deletes it. */
            char extra[EHEM_KID_HEX_SIZE];
            hl_end(&r, "otp derive (again, UNEXPECTED)", rc, HEM_OTP_OK);
            hl_first_line(r.out_text, extra, sizeof extra);
            ehem_test_track(&hl_g.reg, extra);
            hl_done(&r);
            fail_msg("otp derive (again): exit 0, expected 16 (the derived "
                     "key %s is tracked for the teardown)", extra);
        }
        hl_end(&r, "otp derive (again)", rc, 16);
    }
    hl_done(&r);
    return rc;
}

static void test_otp_derive(void **state)
{
    char parent[EHEM_KID_HEX_SIZE], child[EHEM_KID_HEX_SIZE];
    char label[48], code[16];
    (void)state;

    hl_keygen("SHA2-256", NULL, parent);
    ehem_test_label(label, sizeof label);
    otp_derive(parent, label, child);
    assert_int_equal((int)strlen(child), 32);
    /* The derived SHA1 key makes codes. */
    otp_code(child, "1", NULL, NULL, code, sizeof code);
    assert_int_equal((int)strlen(code), 6);
    /* The same seed again: the device's 409. */
    otp_derive(parent, label, NULL);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_kdf),
        cmocka_unit_test(test_otp),
        cmocka_unit_test(test_otp_derive),
    };

    hl_require_integration("test_kdf_otp_live");
    return HL_RUN_GROUP(tests);
}
