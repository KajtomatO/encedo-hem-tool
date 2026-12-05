/*
 * test_random_live.c — live device random generator: SDK 2.0's keyless
 * ehem_random (two calls differ) and the hem-tool `random` flow (output
 * shape, run-to-run difference, no key left behind).
 *
 * verifies: REQ-TOOL-010 (live: `random 32` prints 64 hex chars, two runs
 *           differ, and the key count is unchanged - firmware 1.3.x reads
 *           its DRBG with no key (`--kid` was removed in 2.0: the CLI
 *           refuses it, unit-tested in test_registry.c); on the way the
 *           SDK's REQ-OPS-010 is exercised - two
 *           consecutive ehem_random calls return non-equal output -
 *           verified in the SDK repository; `random 8192 --raw` writes
 *           8192 bytes, `random 8192` 16384 hex digits and a newline, and
 *           `random 8193` is refused - exit 2, nothing sent - the 2.0 bound)
 *
 * Drives hem-tool-core (public API only), like test_keys_rm_live.
 */
#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <cmocka.h>

#include "ehem/ehem.h"
#include "ehem/auth.h"
#include "ehem/crypto.h"
#include "ehem/keymgmt.h"
#include "integration_env.h"
#include "ehem_test_keys.h"

#include "random.h"

typedef struct rnd_state {
    ehem_ctx        *ctx;
    ehem_test_keyreg reg;
} rnd_state;

static int setup(void **state)
{
    rnd_state *s = calloc(1, sizeof *s);
    if (s == NULL) {
        return -1;
    }
    if (ehem_test_ctx(&s->ctx) != EHEM_OK ||
        ehem_login(s->ctx, ehem_test_passphrase()) != EHEM_OK) {
        free(s);
        return -1;
    }
    ehem_test_sweep(s->ctx);
    *state = s;
    return 0;
}

static int teardown(void **state)
{
    rnd_state *s = *state;
    if (s != NULL) {
        ehem_test_cleanup(s->ctx, &s->reg);
        ehem_logout(s->ctx);
        ehem_ctx_destroy(s->ctx);
        free(s);
    }
    return 0;
}

static void test_sdk_random_two_calls_differ(void **state)
{
    rnd_state *s = *state;
    uint8_t a[48], b[48];

    assert_int_equal(ehem_random(s->ctx, a, sizeof a), EHEM_OK);
    assert_int_equal(ehem_random(s->ctx, b, sizeof b), EHEM_OK);
    assert_memory_not_equal(a, b, sizeof a);
}

/* The number of key records the device lists. */
static size_t key_count(ehem_ctx *ctx)
{
    ehem_key_page *page = NULL;
    size_t n;
    assert_int_equal(ehem_key_list_all(ctx, 0, &page), EHEM_OK);
    n = page->listed;
    ehem_key_page_free(page);
    return n;
}

static void run_tool(rnd_state *s, char *hex_out, size_t cap)
{
    hem_random_opts o;
    FILE *out = tmpfile();
    FILE *err = tmpfile();
    char errtxt[512];
    size_t n;

    assert_non_null(out);
    assert_non_null(err);
    memset(&o, 0, sizeof o);
    o.passphrase = ehem_test_passphrase();
    o.count_arg  = "32";
    o.out        = out;
    o.err        = err;

    assert_int_equal(hem_random_run(s->ctx, &o), HEM_RANDOM_OK);

    rewind(err);
    n = fread(errtxt, 1, sizeof errtxt - 1, err);
    errtxt[n] = '\0';
    assert_null(strstr(errtxt, "warning"));

    rewind(out);
    n = fread(hex_out, 1, cap - 1, out);
    hex_out[n] = '\0';
    assert_int_equal((int)n, 65);        /* 64 hex chars + newline */
    for (size_t i = 0; i < 64; i++) {
        assert_true((hex_out[i] >= '0' && hex_out[i] <= '9') ||
                    (hex_out[i] >= 'a' && hex_out[i] <= 'f'));
    }

    fclose(out);
    fclose(err);
}

static void test_tool_random_keyless_and_hygiene(void **state)
{
    rnd_state *s = *state;
    char run1[80], run2[80];
    size_t before;

    before = key_count(s->ctx);
    run_tool(s, run1, sizeof run1);
    run_tool(s, run2, sizeof run2);
    assert_string_not_equal(run1, run2);

    /* No key was created (REQ-TEST-003 hygiene trivially kept): the count
     * is unchanged and a sweep finds nothing EHEMTEST-labeled. */
    assert_int_equal((int)key_count(s->ctx), (int)before);
    assert_int_equal(ehem_test_sweep(s->ctx), 0);
}

/* One `random N` run; returns the exit code, the stdout length in *n. */
static int run_count(rnd_state *s, const char *count, int raw, size_t *n)
{
    hem_random_opts o;
    FILE *out = tmpfile();
    FILE *err = tmpfile();
    int rc;
    long len;

    assert_non_null(out);
    assert_non_null(err);
    memset(&o, 0, sizeof o);
    o.passphrase = ehem_test_passphrase();
    o.count_arg  = count;
    o.raw        = raw;
    o.out        = out;
    o.err        = err;
    o.check_firmware = true;
    rc = hem_random_run(s->ctx, &o);
    fflush(out);
    fseek(out, 0, SEEK_END);
    len = ftell(out);
    *n = (size_t)(len < 0 ? 0 : len);
    fclose(out);
    fclose(err);
    return rc;
}

static void test_tool_random_8192(void **state)
{
    rnd_state *s = *state;
    size_t n = 0;

    assert_int_equal(run_count(s, "8192", 1, &n), HEM_RANDOM_OK);
    assert_int_equal((int)n, 8192);
    assert_int_equal(run_count(s, "8192", 0, &n), HEM_RANDOM_OK);
    assert_int_equal((int)n, 16385);
    assert_int_equal(run_count(s, "8193", 1, &n), HEM_RANDOM_USAGE);
    assert_int_equal((int)n, 0);
}

int main(void)
{
    ehem_require_test_url();
    if (ehem_test_passphrase() == NULL) {
        fprintf(stderr, "EHEM_TEST_PASSPHRASE not set — skipping\n");
        return EHEM_SKIP_EXIT;
    }

    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_sdk_random_two_calls_differ),
        cmocka_unit_test(test_tool_random_keyless_and_hygiene),
        cmocka_unit_test(test_tool_random_8192),
    };
    if (ehem_global_init() != EHEM_OK) {
        return 1;
    }
    int failed = cmocka_run_group_tests(tests, setup, teardown);
    ehem_global_cleanup();
    return failed;
}
