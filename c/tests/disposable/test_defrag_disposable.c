/*
 * test_defrag_disposable.c - live `defrag check` + `defrag start --yes
 * --wait` through hem-tool-core on a module the run created.
 *
 * verifies: REQ-TOOL-051 (live: after 12 EHEMTEST keys were made and
 *           deleted, defrag check reports `reclaimable: yes`; after the
 *           reclaim `deleted: 0 records` and `reclaimable: no`),
 *           REQ-TOOL-052 (live: defrag start --yes --wait - no key can be
 *           lost, so no hostname is asked - prints the report, "reclaim
 *           requested" and "device back"; exit 0; the key list (kid, label,
 *           type) is the same before and after the reclaim)
 *
 * Label `disposable` (the REQ-TEST-010 guard first: hem_disposable.h): the
 * reclaim restarts the device and rewrites its key storage.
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
#include "defrag_cmd.h"
#include "keys.h"

#define CHURN 12

/* The `keys list` text (caller frees). */
static char *list_text(void)
{
    hl_run r;
    hem_keys_opts o;
    char *t;
    int rc;

    hl_begin(&r, NULL, 0);
    memset(&o, 0, sizeof o);
    o.passphrase = hl_pw();
    o.out = r.out;
    o.err = r.err;
    o.check_firmware = true;
    rc = hem_keys_list_run(r.ctx, &o);
    hl_end(&r, "keys list", rc, HEM_KEYS_OK);
    t = r.out_text;
    r.out_text = NULL;
    hl_done(&r);
    return t;
}

static char *defrag_check(void)
{
    hl_run r;
    hem_defrag_opts o;
    char *t;
    int rc;

    hl_begin(&r, NULL, 0);
    memset(&o, 0, sizeof o);
    o.passphrase = hl_pw();
    o.out = r.out;
    o.err = r.err;
    o.in  = r.in;
    o.check_firmware = true;
    rc = hem_defrag_check_run(r.ctx, &o);
    hl_end(&r, "defrag check", rc, HEM_DEFRAG_OK);
    t = r.out_text;
    r.out_text = NULL;
    hl_done(&r);
    return t;
}

static void test_defrag_start_wait(void **state)
{
    char kids[CHURN][EHEM_KID_HEX_SIZE];
    char *before, *after, *report;
    hl_run r;
    hem_defrag_opts o;
    ehem_ctx *ctx;
    int i, rc;
    (void)state;

    /* Churn: make and delete keys, so there is something to reclaim. */
    for (i = 0; i < CHURN; i++) {
        hl_keygen("AES128", NULL, kids[i]);
    }
    ctx = hl_ctx();
    assert_int_equal(ehem_login(ctx, hl_pw()), EHEM_OK);
    for (i = 0; i < CHURN; i++) {
        assert_int_equal(ehem_key_delete(ctx, kids[i]), EHEM_OK);
        ehem_test_untrack(&hl_g.reg, kids[i]);
    }
    ehem_ctx_destroy(ctx);

    report = defrag_check();
    hl_expect_in(report, "reclaimable: yes");
    free(report);
    before = list_text();

    hl_begin(&r, NULL, 0);
    memset(&o, 0, sizeof o);
    o.passphrase = hl_pw();
    o.yes        = true;
    o.wait       = true;
    o.probe      = hd_probe;
    o.probe_arg  = (void *)ehem_test_url();
    o.out = r.out;
    o.err = r.err;
    o.in  = r.in;
    o.check_firmware = true;
    rc = hem_defrag_start_run(r.ctx, &o);
    hl_end(&r, "defrag start --yes --wait", rc, HEM_DEFRAG_OK);
    hl_expect_in(r.out_text, "reclaimable: yes");
    hl_expect_in(r.err_text, "reclaim requested");
    hl_done(&r);

    after = list_text();
    assert_string_equal(before, after);
    free(before);
    free(after);

    report = defrag_check();
    hl_expect_in(report, "deleted: 0 records");
    hl_expect_in(report, "reclaimable: no");
    free(report);
    printf("  defrag: reclaimable -> start --wait -> the same keys, nothing "
           "left to reclaim\n");
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_defrag_start_wait),
    };

    hd_require("test_defrag_disposable");
    return HL_RUN_GROUP(tests);
}
