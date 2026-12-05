/*
 * hem_disposable.h - what hem-tool's `disposable` live tests share: the
 * SDK's REQ-TEST-010 guard first, the passphrase, and the restart probe
 * the CLI uses (a fresh short-timeout context per status read, paced one
 * second apart).
 *
 * supports: REQ-PKG-004 (the `disposable` label), REQ-PKG-005 (the live job
 *           runs it last)
 *
 * A disposable test reboots, reclaims, wipes and re-initialises the module
 * it talks to, so it may run only against a module the run itself created:
 * ehem_require_disposable() (the SDK's tests/support/disposable_env.h,
 * from c/sdk - the guard of the SDK's own disposable tests, REQ-TEST-010)
 * runs before any request - EHEM_TEST_DISPOSABLE exactly "1", the host of
 * EHEM_TEST_URL a loopback host by libcurl's URL parser, no proxy variable
 * applying to it - else the test skips (exit 77) with the reason; then one
 * unauthenticated version read must report a firmware ending in "-sim"
 * (a physical device forwarded to a loopback port is kept out), then the
 * 1.3.x firmware gate. The binaries link CURL::libcurl for the parser.
 */
#ifndef HEM_DISPOSABLE_H
#define HEM_DISPOSABLE_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ehem/ehem.h"
#include "ehem/system.h"
#include "integration_env.h"
#include "disposable_env.h"

/* The guard (no request before it), then EHEM_TEST_PASSPHRASE. */
static inline void hd_require(const char *name)
{
    const char *pw;

    ehem_require_disposable();
    pw = ehem_test_passphrase();
    if (pw == NULL || pw[0] == '\0') {
        fprintf(stderr, "%s: EHEM_TEST_PASSPHRASE not set - skipping\n", name);
        exit(EHEM_SKIP_EXIT);
    }
}

/* The CLI's restart probe (main.c reboot_probe): `arg` is the URL; a fresh
 * context with the harness TLS mode, 3 s connect / 4 s total, paced 1 s. */
static inline ehem_rc hd_probe(void *arg, ehem_status_info **out)
{
    const char *url = (const char *)arg;
    ehem_options opts;
    ehem_ctx *probe = NULL;
    ehem_rc rc;

    ehem_test_options(&opts);
    opts.connect_timeout_ms = 3000;
    opts.total_timeout_ms   = 4000;
    opts.request_pace_ms    = 1000;
    opts.no_auto_checkin    = 1;
    *out = NULL;
    rc = ehem_ctx_create(url, &opts, &probe);
    if (rc == EHEM_OK) {
        rc = ehem_system_status(probe, out);
    }
    ehem_ctx_destroy(probe);
    return rc;
}

/* The device's uptime now (an unauthenticated status read), or -1. */
static inline long long hd_uptime(const char *url)
{
    ehem_status_info *st = NULL;
    long long up = -1;

    if (hd_probe((void *)url, &st) == EHEM_OK) {
        up = (long long)st->uptime;
    }
    ehem_system_status_free(st);
    return up;
}

#endif /* HEM_DISPOSABLE_H */
