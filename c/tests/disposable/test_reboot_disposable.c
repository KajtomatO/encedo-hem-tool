/*
 * test_reboot_disposable.c - live `reboot --wait` through hem-tool-core
 * (reboot_cmd.c, the code main() calls) on a module the run created.
 *
 * verifies: REQ-TOOL-014 (live: `reboot --wait` exits 0 with "device back";
 *           the uptime afterwards is below the one read before - the device
 *           did restart; an EHEMTEST key made before the reboot is still
 *           listed afterwards, and a sign-in works again)
 *
 * Label `disposable` (the REQ-TEST-010 guard first: hem_disposable.h). A
 * reboot ends every session token of every user, so never against a shared
 * module.
 */
#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <cmocka.h>

#include "hem_live.h"
#include "hem_disposable.h"
#include "reboot_cmd.h"

static void test_reboot_wait(void **state)
{
    char kid[EHEM_KID_HEX_SIZE];
    hl_run r;
    hem_reboot_opts o;
    long long before, after;
    ehem_ctx *ctx;
    ehem_key_page *page = NULL;
    size_t i;
    int found = 0, rc;
    (void)state;

    hl_keygen("ED25519", NULL, kid);
    before = hd_uptime(ehem_test_url());
    printf("  uptime before: %lld s\n", before);

    hl_begin(&r, NULL, 0);
    memset(&o, 0, sizeof o);
    o.passphrase = hl_pw();
    o.wait       = true;
    o.probe      = hd_probe;
    o.probe_arg  = (void *)ehem_test_url();
    o.err        = r.err;
    rc = hem_reboot_run(r.ctx, &o);
    hl_end(&r, "reboot --wait", rc, HEM_REBOOT_OK);
    hl_expect_in(r.err_text, "reboot accepted");
    hl_expect_in(r.err_text, "device back after");
    hl_done(&r);

    after = hd_uptime(ehem_test_url());
    printf("  uptime after: %lld s\n", after);
    assert_true(after >= 0);
    /* The settle gives a fresh device >= 10 s first, so the new boot is
     * always younger than the uptime read before the request. */
    assert_true(before < 10 || after < before);

    /* The key survived; a sign-in works on the new boot (the SDK checks in
     * when the clock is unset). */
    ctx = hl_ctx();
    assert_int_equal(ehem_login(ctx, hl_pw()), EHEM_OK);
    assert_int_equal(ehem_key_list_all(ctx, 0, &page), EHEM_OK);
    for (i = 0; i < page->listed; i++) {
        if (strcmp(page->entries[i].kid, kid) == 0) {
            found = 1;
        }
    }
    ehem_key_page_free(page);
    ehem_ctx_destroy(ctx);
    assert_true(found);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_reboot_wait),
    };

    hd_require("test_reboot_disposable");
    return HL_RUN_GROUP(tests);
}
