/*
 * test_attest_live.c - live `attest show` and `attest token` through
 * hem-tool-core on the configured device (hem_live.h).
 *
 * verifies: REQ-TOOL-064 (live: attest show prints the `genuine:` line
 *           and, where the device sends them, `crt:` and its crt-* lines;
 *           --nonce hex: of 32 bytes is bound - exit 0; every run notes
 *           UNVERIFIED on stderr),
 *           REQ-TOOL-065 (live: attest token --aud ehemtest prints jwt /
 *           header / payload lines and the host-drawn `nonce:` (64 hex
 *           digits), the payload naming the aud; with --nonce no `nonce:`
 *           line; with an EHEMTEST SECP256R1 ExDSA KID, --metadata and
 *           --pop signature the payload carries the kid and a pop member;
 *           UNVERIFIED on stderr)
 */
#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <cmocka.h>

#include "hem_live.h"
#include "attest_cmd.h"

static void opts_for(hem_attest_opts *o, hl_run *r)
{
    memset(o, 0, sizeof *o);
    o->passphrase = hl_pw();
    o->out = r->out;
    o->err = r->err;
    o->check_firmware = true;
}

static void test_show(void **state)
{
    hl_run r;
    hem_attest_opts o;
    int rc;
    (void)state;

    hl_begin(&r, NULL, 0);
    opts_for(&o, &r);
    rc = hem_attest_show_run(r.ctx, &o);
    hl_end(&r, "attest show", rc, HEM_ATTEST_OK);
    hl_expect_in(r.out_text, "genuine: ");
    hl_expect_in(r.err_text, "UNVERIFIED");
    printf("  attest show: genuine%s%s\n",
           strstr(r.out_text, "\ncrt: ") != NULL ? ", crt" : "",
           strstr(r.out_text, "crt-subject-cn: ") != NULL ? ", crt-* lines" : "");
    hl_done(&r);

    hl_begin(&r, NULL, 0);
    opts_for(&o, &r);
    o.nonce = "hex:000102030405060708090a0b0c0d0e0f"
              "101112131415161718191a1b1c1d1e1f";
    rc = hem_attest_show_run(r.ctx, &o);
    hl_end(&r, "attest show --nonce", rc, HEM_ATTEST_OK);
    hl_expect_in(r.out_text, "genuine: ");
    hl_done(&r);
}

static void test_token(void **state)
{
    hl_run r;
    hem_attest_opts o;
    char kid[EHEM_KID_HEX_SIZE], nonce[160], payload[8192];
    int rc;
    (void)state;

    hl_begin(&r, NULL, 0);
    opts_for(&o, &r);
    o.aud = "ehemtest";
    rc = hem_attest_token_run(r.ctx, &o);
    hl_end(&r, "attest token", rc, HEM_ATTEST_OK);
    hl_expect_in(r.out_text, "jwt: ");
    hl_expect_in(r.out_text, "header: ");
    hl_field(r.out_text, "payload", payload, sizeof payload);
    hl_expect_in(payload, "ehemtest");
    hl_field(r.out_text, "nonce", nonce, sizeof nonce);
    assert_int_equal((int)strlen(nonce), 64);
    hl_expect_in(r.err_text, "UNVERIFIED");
    hl_done(&r);

    hl_begin(&r, NULL, 0);
    opts_for(&o, &r);
    o.aud   = "ehemtest";
    o.nonce = "text:ehemtest-nonce-0123456789abcdef0";
    rc = hem_attest_token_run(r.ctx, &o);
    hl_end(&r, "attest token --nonce", rc, HEM_ATTEST_OK);
    assert_null(strstr(r.out_text, "\nnonce: "));
    hl_done(&r);

    hl_keygen("SECP256R1", "ExDSA", kid);
    hl_begin(&r, NULL, 0);
    opts_for(&o, &r);
    o.aud      = "ehemtest";
    o.kid      = kid;
    o.metadata = true;
    o.pop      = "signature";
    rc = hem_attest_token_run(r.ctx, &o);
    hl_end(&r, "attest token KID --metadata --pop signature", rc,
           HEM_ATTEST_OK);
    hl_field(r.out_text, "payload", payload, sizeof payload);
    hl_expect_in(payload, kid);
    hl_expect_in(payload, "\"pop\"");
    hl_done(&r);
    printf("  attest token: device-only, --nonce, KID + metadata + pop\n");
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_show),
        cmocka_unit_test(test_token),
    };

    hl_require_integration("test_attest_live");
    return HL_RUN_GROUP(tests);
}
