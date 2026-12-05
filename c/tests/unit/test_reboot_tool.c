/*
 * test_reboot_tool.c - hem-tool `reboot [--wait]` through hem-tool-core
 * (reboot_cmd.c) over the SDK's fake transport, offline.
 *
 * verifies: REQ-TOOL-014 (the order: one unauthenticated status read, then
 *           the login and GET /api/system/reboot; without --wait the "should
 *           answer again" line and exit 0; with --wait a probe answering with
 *           a LOWER uptime than the one read before is back - exit 0 "device
 *           back"; a device that only keeps answering with a higher uptime
 *           is not back - exit 1 "did not return" after the attempts; a
 *           refused reboot is reported with the SDK detail, a 409 is the
 *           state exit 16, a 400 exit 1)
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
#include "ehem/system.h"
#include "reboot_cmd.h"
#include "proto_auth.h"
#include "ejwt.h"
#include "transport.h"
#include "fake_transport.h"
#include "fixtures/ejwt_login_vector.h"
#include "tool_run.h"

static const char STATUS_UP500[] =
    "{\"ctx\":0,\"uptime\":500,\"temp\":35,\"fls_state\":0,\"cc_mode\":0}";

/* A scripted probe: each call answers with the next uptime (< 0 = down). */
typedef struct {
    const int64_t *uptimes;
    size_t         n;
    size_t         calls;
} probe_script;

static ehem_rc scripted_probe(void *arg, ehem_status_info **out)
{
    probe_script *s = (probe_script *)arg;
    size_t i = s->calls++;

    *out = NULL;
    if (i >= s->n || s->uptimes[i] < 0) {
        return EHEM_ERR_UNREACHABLE;
    }
    *out = calloc(1, sizeof **out);
    assert_non_null(*out);
    (*out)->uptime = s->uptimes[i];
    return EHEM_OK;
}

static void opts_for(hem_reboot_opts *o, tr_run *r, bool wait, probe_script *ps)
{
    memset(o, 0, sizeof *o);
    o->passphrase = EJWT_FX_PASSPHRASE;
    o->wait       = wait;
    o->probe      = scripted_probe;
    o->probe_arg  = ps;
    o->wait_attempts = 5;
    o->err        = r->err;
}

static void test_reboot_no_wait(void **state)
{
    static const tr_reply rep[] = { { 200, STATUS_UP500 } };
    tr_run r;
    hem_reboot_opts o;
    probe_script ps = { NULL, 0, 0 };
    (void)state;

    /* The status read comes before the login: script it first. */
    tr_begin(&r, 0, rep, 1, NULL, 0);
    tr_push_login(r.fake);
    tr_push(r.fake, 200, "{}");
    opts_for(&o, &r, false, &ps);
    assert_int_equal(hem_reboot_run(r.ctx, &o), HEM_REBOOT_OK);
    tr_end(&r);
    assert_int_equal((int)r.requests, 4);
    assert_string_equal(tr_path(&r, 0), "/api/system/status");
    assert_string_equal(tr_path(&r, 3), "/api/system/reboot");
    tr_expect_in(r.err_text, "reboot accepted");
    tr_expect_in(r.err_text, "should answer again");
    assert_int_equal((int)ps.calls, 0);
    tr_done(&r);
}

static void test_reboot_wait_lower_uptime(void **state)
{
    static const tr_reply rep[] = { { 200, STATUS_UP500 } };
    static const int64_t ups[] = { 501, 2 };   /* old instance, then new boot */
    tr_run r;
    hem_reboot_opts o;
    probe_script ps = { ups, 2, 0 };
    (void)state;

    tr_begin(&r, 0, rep, 1, NULL, 0);
    tr_push_login(r.fake);
    tr_push(r.fake, 200, "{}");
    opts_for(&o, &r, true, &ps);
    assert_int_equal(hem_reboot_run(r.ctx, &o), HEM_REBOOT_OK);
    tr_end(&r);
    tr_expect_in(r.err_text, "device back after");
    assert_int_equal((int)ps.calls, 2);
    tr_done(&r);
}

static void test_reboot_wait_never_back(void **state)
{
    static const tr_reply rep[] = { { 200, STATUS_UP500 } };
    static const int64_t ups[] = { 501, 502, 503, 504, 505, 506 };
    tr_run r;
    hem_reboot_opts o;
    probe_script ps = { ups, 6, 0 };
    (void)state;

    tr_begin(&r, 0, rep, 1, NULL, 0);
    tr_push_login(r.fake);
    tr_push(r.fake, 200, "{}");
    opts_for(&o, &r, true, &ps);
    assert_int_equal(hem_reboot_run(r.ctx, &o), HEM_REBOOT_RUNTIME);
    tr_end(&r);
    tr_expect_in(r.err_text, "did not return");
    assert_int_equal((int)ps.calls, 5);    /* wait_attempts */
    tr_done(&r);
}

static void test_reboot_refused(void **state)
{
    static const tr_reply rep[] = { { 200, STATUS_UP500 } };
    tr_run r;
    hem_reboot_opts o;
    probe_script ps = { NULL, 0, 0 };
    (void)state;

    /* 409: the state exit. */
    tr_begin(&r, 0, rep, 1, NULL, 0);
    tr_push_login(r.fake);
    tr_push(r.fake, 409, "{}");
    opts_for(&o, &r, true, &ps);
    assert_int_equal(hem_reboot_run(r.ctx, &o), 16);
    tr_end(&r);
    tr_expect_in(r.err_text, "error: reboot:");
    assert_null(strstr(r.err_text, "reboot accepted"));
    assert_int_equal((int)ps.calls, 0);
    tr_done(&r);

    /* 400: a device rejection, exit 1 (REQ-TOOL-037). */
    tr_begin(&r, 0, rep, 1, NULL, 0);
    tr_push_login(r.fake);
    tr_push(r.fake, 400, "{}");
    opts_for(&o, &r, false, &ps);
    assert_int_equal(hem_reboot_run(r.ctx, &o), HEM_REBOOT_RUNTIME);
    tr_end(&r);
    tr_expect_in(r.err_text, "the device rejected the request (HTTP 400)");
    tr_done(&r);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_reboot_no_wait),
        cmocka_unit_test(test_reboot_wait_lower_uptime),
        cmocka_unit_test(test_reboot_wait_never_back),
        cmocka_unit_test(test_reboot_refused),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}
