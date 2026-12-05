/*
 * test_wipe_disposable.c - live `wipe-device --wait [--factory]` and the
 * re-initialisation with hem-tool's own `init-device`, through
 * hem-tool-core on a module the run created. Built twice:
 * test_wipe_classic_disposable (HD_WIPE_FACTORY 0) and
 * test_wipe_factory_disposable (HD_WIPE_FACTORY 1).
 *
 * verifies: REQ-TOOL-022 / REQ-TOOL-035 (live: wipe-device --wait [--factory]
 *           with the device hostname typed on its input prints the banner,
 *           "accepted" and "device back (https: ...) - uninitialised";
 *           exit 0; the status over http:// then reports the module
 *           uninitialised; a wrong hostname first -> exit 3, nothing
 *           changed (the module still initialised)),
 *           REQ-TOOL-021 / REQ-TOOL-034 (live: init-device over the http://
 *           URL with the run's passphrase, a host-random master secret
 *           (EHEM_MASTER_SECRET_HEX's form), the saved user / e-mail /
 *           hostname and --policy of the saved policy -> exit 0, the format
 *           wait done; config then reports the same policy, user and
 *           hostname; init-device again -> exit 3, already initialised)
 *
 * Label `disposable` (the REQ-TEST-010 guard first: hem_disposable.h). The
 * module is left initialised with the leg's passphrase and policy, so the
 * order of the two binaries does not matter (RUN_SERIAL). Nothing secret is
 * printed: the master secret lives in a buffer wiped after the init, the
 * passphrase is the harness's.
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
#include "init_cmd.h"
#include "osrand.h"
#include "secret_out.h"
#include "wipe.h"

#ifndef HD_WIPE_FACTORY
#error "HD_WIPE_FACTORY must be 0 or 1"
#endif

#define TAG (HD_WIPE_FACTORY ? "[wipe --factory]" : "[wipe]")

static struct {
    char     user[64], email[64], hostname[64];
    unsigned policy;
    char     http_url[EHEM_TEST_HOST_MAX + 8];
    int      wiped, reinited;
} g;

/* An unauthenticated context on the module's http:// URL (the post-wipe
 * probe of wipe-device and the URL init-device runs over). */
static ehem_ctx *http_ctx(long pace_ms)
{
    ehem_options opts;
    ehem_ctx *ctx = NULL;

    ehem_options_init(&opts);
    opts.connect_timeout_ms = 3000;
    opts.total_timeout_ms   = (pace_ms > 0) ? 4000 : 120000;
    opts.request_pace_ms    = pace_ms;
    assert_int_equal(ehem_ctx_create(g.http_url, &opts, &ctx), EHEM_OK);
    return ctx;
}

static void keep(char *dst, size_t cap, const char *src)
{
    size_t n = (src != NULL) ? strlen(src) : 0;
    assert_true(n < cap);
    memcpy(dst, src != NULL ? src : "", n + 1);
}

/* The leg's personalisation, from the initialised module. */
static void test_preflight(void **state)
{
    ehem_ctx *ctx = hl_ctx();
    ehem_config_info *cfg = NULL;
    char host[EHEM_TEST_HOST_MAX];
    (void)state;

    assert_int_equal(ehem_login(ctx, hl_pw()), EHEM_OK);
    assert_int_equal(ehem_system_config(ctx, &cfg), EHEM_OK);
    keep(g.user, sizeof g.user, cfg->user);
    keep(g.hostname, sizeof g.hostname, cfg->hostname);
    keep(g.email, sizeof g.email,
         (cfg->email != NULL && cfg->email[0] != '\0') ? cfg->email
                                                       : "test@playground.local");
    g.policy = cfg->has_policy ? cfg->policy : 0u;
    ehem_system_config_free(cfg);
    ehem_ctx_destroy(ctx);
    assert_true(g.user[0] != '\0' && g.hostname[0] != '\0');
    assert_int_equal(ehem_test_url_host(ehem_test_url(), host, sizeof host), 1);
    snprintf(g.http_url, sizeof g.http_url, "http://%s", host);
    printf("%s preflight: policy 0x%x, user / e-mail / hostname kept\n", TAG,
           g.policy);
}

static int run_wipe(const char *typed, char **out_text)
{
    hl_run r;
    hem_wipe_opts o;
    ehem_ctx *probe = http_ctx(1000);
    char line[80];
    int rc;

    snprintf(line, sizeof line, "%s\n", typed);
    hl_begin(&r, line, strlen(line));
    memset(&o, 0, sizeof o);
    o.passphrase    = hl_pw();
    o.factory       = HD_WIPE_FACTORY;
    o.wait_back     = 1;
    o.poll_delay_ms = 0;          /* the probe context paces itself */
    o.probe         = probe;
    o.in  = r.in;
    o.out = r.out;
    o.err = r.err;
    o.check_firmware = true;
    rc = hem_wipe_device_run(r.ctx, &o);
    r.out_text = hl_slurp(r.out, &r.out_len);
    r.err_text = hl_slurp(r.err, NULL);
    printf("%s wipe-device --wait%s: exit %d\n%s%s", TAG,
           HD_WIPE_FACTORY ? " --factory" : "", rc, r.out_text, r.err_text);
    *out_text = r.out_text;
    r.out_text = NULL;
    hl_done(&r);
    ehem_ctx_destroy(probe);
    return rc;
}

static void test_wipe(void **state)
{
    char *out = NULL;
    ehem_ctx *probe;
    ehem_status_info *st = NULL;
    (void)state;

    /* A wrong hostname: nothing changes. */
    assert_int_equal(run_wipe("not-the.host", &out), HEM_WIPE_DECLINED);
    hl_expect_in(out, "aborted - nothing was changed");
    free(out);

    assert_int_equal(run_wipe(g.hostname, &out), HEM_WIPE_OK);
    hl_expect_in(out, "accepted");
    hl_expect_in(out, "device back (https: ");
    hl_expect_in(out, "uninitialised");
    free(out);

    probe = http_ctx(0);
    assert_int_equal(ehem_system_status(probe, &st), EHEM_OK);
    assert_true(st->has_inited && !st->inited);
    printf("%s after the wipe: inited false, https %s\n", TAG,
           st->has_https ? (st->https ? "true" : "false") : "(absent)");
    ehem_system_status_free(st);
    ehem_ctx_destroy(probe);
    g.wiped = 1;
}

static int run_init(char **out_text)
{
    hl_run r;
    hem_init_opts o;
    uint8_t secret[32];
    char hex[65], pol[96];
    size_t i;
    int rc;

    assert_int_equal(hem_tool_os_random(secret, sizeof secret), 0);
    for (i = 0; i < sizeof secret; i++) {
        snprintf(hex + 2 * i, 3, "%02x", secret[i]);
    }
    hem_tool_wipe(secret, sizeof secret);
    hem_policy_format(g.policy, pol, sizeof pol);

    hl_begin(&r, NULL, 0);
    ehem_ctx_destroy(r.ctx);
    r.ctx = http_ctx(0);
    memset(&o, 0, sizeof o);
    o.passphrase  = hl_pw();
    o.master_hex  = hex;
    o.user        = g.user;
    o.email       = g.email;
    o.hostname    = g.hostname;
    o.policy_list = pol;
    o.poll_delay_ms = 1000;
    o.out = r.out;
    o.err = r.err;
    o.check_firmware = true;
    rc = hem_init_device_run(r.ctx, &o);
    hem_tool_wipe(hex, sizeof hex);
    r.out_text = hl_slurp(r.out, &r.out_len);
    r.err_text = hl_slurp(r.err, NULL);
    /* The init's report has no secret (the master secret came in; no
     * mnemonic is generated); print it. */
    printf("%s init-device --policy %s: exit %d\n%s%s", TAG, pol, rc,
           r.out_text, r.err_text);
    *out_text = r.out_text;
    r.out_text = NULL;
    hl_done(&r);
    return rc;
}

static void test_reinit(void **state)
{
    char *out = NULL;
    (void)state;

    if (!g.wiped) {
        fail_msg("%s", "the wipe did not go through - nothing to re-initialise");
    }
    assert_int_equal(run_init(&out), HEM_INIT_OK);
    hl_expect_in(out, "initialised");
    free(out);
    g.reinited = 1;
}

static void test_verify(void **state)
{
    ehem_ctx *ctx;
    ehem_config_info *cfg = NULL;
    char *out = NULL;
    (void)state;

    if (!g.reinited) {
        fail_msg("%s", "the module was not re-initialised");
    }
    ctx = hl_ctx();
    assert_int_equal(ehem_login(ctx, hl_pw()), EHEM_OK);
    assert_int_equal(ehem_system_config(ctx, &cfg), EHEM_OK);
    assert_true(cfg->has_policy);
    assert_int_equal(cfg->policy, g.policy);
    assert_string_equal(cfg->user, g.user);
    assert_string_equal(cfg->hostname, g.hostname);
    ehem_system_config_free(cfg);
    ehem_ctx_destroy(ctx);
    printf("%s after the re-init: policy, user and hostname as before\n", TAG);

    assert_int_equal(run_init(&out), HEM_INIT_ALREADY);
    free(out);
}

/* The post-wipe probe, the status check and init-device go to
 * http://<host> (port 80) - a URL the guard never read. Only a URL of the
 * plain https://<host>[/] form makes that the same module: an explicit port
 * or a path is refused before any request (exit 77, as the guard). */
static void require_plain_url(const char *name)
{
    CURLU *h = curl_url();
    char *port = NULL, *path = NULL;
    int ok = 0;

    if (h != NULL &&
        curl_url_set(h, CURLUPART_URL, ehem_test_url(), 0) == CURLUE_OK &&
        curl_url_get(h, CURLUPART_PORT, &port, 0) == CURLUE_NO_PORT &&
        curl_url_get(h, CURLUPART_PATH, &path, 0) == CURLUE_OK &&
        path != NULL && (path[0] == '\0' || strcmp(path, "/") == 0)) {
        ok = 1;
    }
    curl_free(port);
    curl_free(path);
    curl_url_cleanup(h);
    if (!ok) {
        fprintf(stderr, "%s: EHEM_TEST_URL has an explicit port or a path - "
                        "the re-init over http://<host> would reach another "
                        "module - skipping\n", name);
        exit(EHEM_SKIP_EXIT);
    }
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_preflight),
        cmocka_unit_test(test_wipe),
        cmocka_unit_test(test_reinit),
        cmocka_unit_test(test_verify),
    };

    hd_require(HD_WIPE_FACTORY ? "test_wipe_factory_disposable"
                               : "test_wipe_classic_disposable");
    require_plain_url(HD_WIPE_FACTORY ? "test_wipe_factory_disposable"
                                      : "test_wipe_classic_disposable");
    return HL_RUN_GROUP(tests);
}
