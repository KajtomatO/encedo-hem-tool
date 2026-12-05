/*
 * test_system_live.c - live read-only system commands through
 * hem-tool-core on the configured device (hem_live.h): `status`,
 * `config`, `selftest`, `defrag check`, `logs list` and `logs key`.
 *
 * verifies: REQ-TOOL-001 / REQ-TOOL-053 (live: status prints the Device
 *           line, uptime and the health line; exit 0),
 *           REQ-TOOL-054 (live: config prints `policy:` with the names of
 *           the policy the device reports - the same bits the harness reads
 *           - and `hostname:`),
 *           REQ-TOOL-013 (live: selftest PASS, exit 0),
 *           REQ-TOOL-051 (live: defrag check prints the report and its
 *           `reclaimable:` verdict, exit 0 - read-only),
 *           REQ-TOOL-012 (live: logs list prints 8-hex ids, logs key
 *           `proof: valid` for a fresh host challenge)
 */
#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <cmocka.h>

#include "hem_live.h"
#include "config_cmd.h"
#include "defrag_cmd.h"
#include "init_cmd.h"
#include "logs.h"
#include "selftest.h"
#include "status_cmd.h"

static void test_status(void **state)
{
    hl_run r;
    int rc;
    (void)state;

    hl_begin(&r, NULL, 0);
    rc = hem_status_run(r.ctx, ehem_test_url(), r.out, r.err);
    hl_end(&r, "status", rc, 0);
    hl_expect_in(r.out_text, "Device: ");
    hl_expect_in(r.out_text, "uptime: ");
    hl_expect_in(r.out_text, "health: ");
    hl_done(&r);
}

static void test_config(void **state)
{
    hl_run r;
    hem_config_opts o;
    char want[160], line[200];
    int rc;
    (void)state;

    hl_begin(&r, NULL, 0);
    memset(&o, 0, sizeof o);
    o.passphrase = hl_pw();
    o.out = r.out;
    o.err = r.err;
    o.check_firmware = true;
    rc = hem_config_run(r.ctx, &o);
    hl_end(&r, "config", rc, HEM_CONFIG_OK);
    hl_field(r.out_text, "policy", line, sizeof line);
    hem_policy_format(hl_policy(), want, sizeof want);
    if (strncmp(line, want, strlen(want)) != 0 ||
        (line[strlen(want)] != ' ' && line[strlen(want)] != '\0')) {
        fail_msg("config 'policy: %s' does not start with '%s'", line, want);
    }
    hl_expect_in(r.out_text, "hostname: ");
    printf("  config: policy %s\n", want);
    hl_done(&r);
}

static void test_selftest(void **state)
{
    hl_run r;
    hem_selftest_opts o;
    int rc;
    (void)state;

    hl_begin(&r, NULL, 0);
    memset(&o, 0, sizeof o);
    o.passphrase = hl_pw();
    o.out = r.out;
    o.err = r.err;
    o.check_firmware = true;
    rc = hem_selftest_run(r.ctx, &o);
    hl_end(&r, "selftest", rc, HEM_SELFTEST_OK);
    hl_expect_in(r.out_text, "selftest: PASS");
    hl_done(&r);
}

static void test_defrag_check(void **state)
{
    hl_run r;
    hem_defrag_opts o;
    int rc;
    (void)state;

    hl_begin(&r, NULL, 0);
    memset(&o, 0, sizeof o);
    o.passphrase = hl_pw();
    o.out = r.out;
    o.err = r.err;
    o.in  = r.in;
    o.check_firmware = true;
    rc = hem_defrag_check_run(r.ctx, &o);
    hl_end(&r, "defrag check", rc, HEM_DEFRAG_OK);
    hl_expect_in(r.out_text, "used: ");
    hl_expect_in(r.out_text, "reclaimable: ");
    hl_done(&r);
}

static void test_logs(void **state)
{
    hl_run r;
    hem_logs_opts o;
    int rc;
    (void)state;

    hl_begin(&r, NULL, 0);
    memset(&o, 0, sizeof o);
    o.passphrase = hl_pw();
    o.out = r.out;
    o.err = r.err;
    o.check_firmware = true;
    rc = hem_logs_list_run(r.ctx, &o);
    hl_end(&r, "logs list", rc, HEM_LOGS_OK);
    if (r.out_len > 0) {
        char first[32];
        hl_first_line(r.out_text, first, sizeof first);
        assert_int_equal((int)strlen(first), 8);
    }
    hl_done(&r);

    hl_begin(&r, NULL, 0);
    memset(&o, 0, sizeof o);
    o.passphrase = hl_pw();
    o.out = r.out;
    o.err = r.err;
    o.check_firmware = true;
    rc = hem_logs_key_run(r.ctx, &o);
    hl_end(&r, "logs key", rc, HEM_LOGS_OK);
    hl_expect_in(r.out_text, "key: ");
    hl_expect_in(r.out_text, "proof: valid");
    hl_done(&r);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_status),
        cmocka_unit_test(test_config),
        cmocka_unit_test(test_selftest),
        cmocka_unit_test(test_defrag_check),
        cmocka_unit_test(test_logs),
    };

    hl_require_integration("test_system_live");
    return HL_RUN_GROUP(tests);
}
