/*
 * hem_live.h - the shared harness of hem-tool's live tests (CTest labels
 * `integration` and `disposable`): each command runs IN-PROCESS through
 * hem-tool-core (the code main() calls), on a fresh context of the
 * configured device, with its stdout / stderr captured.
 *
 * supports: REQ-PKG-004 (the live labels), REQ-PKG-005 (the live job)
 *
 * Header-only (static), public SDK API + hem-tool-core + the SDK's test
 * support headers integration_env.h / ehem_test_keys.h (from c/sdk). Include
 * after cmocka.h. Every key a test makes carries the EHEMTEST label prefix
 * (REQ-TEST-003 of the SDK, which hem-tool's live tests follow) and is
 * tracked for the teardown, pass or fail; every file a test writes is a
 * "hemlive-*" file in the test's working directory, removed in the
 * teardown. Nothing secret is printed: the passphrase is never written,
 * secret outputs go to tmpfile() streams or to the test's own files.
 *
 * Policy awareness: hl_policy() reads the device policy once (a login and
 * GET /api/system/config - `config`'s own SDK call); a test asserts the
 * outcome the policy implies (e.g. `ecdh` without --hash exits 3 when the
 * policy lacks raw_ecdh_enabled), so no test is skipped for a policy.
 */
#ifndef HEM_LIVE_H
#define HEM_LIVE_H

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "ehem/ehem.h"
#include "ehem/auth.h"
#include "ehem/keymgmt.h"
#include "ehem/system.h"
#include "integration_env.h"
#include "ehem_test_keys.h"

#include "keys.h"

/* --- the per-binary state ------------------------------------------------- */

#define HL_MAX_FILES 48
#define HL_PATH_MAX  96

typedef struct {
    ehem_test_keyreg reg;                     /* the EHEMTEST keys made */
    char             files[HL_MAX_FILES][HL_PATH_MAX];
    size_t           nfiles;
    int              policy_read;             /* hl_policy() cached */
    unsigned         policy;
} hl_state;

static hl_state hl_g;

/* A fresh context of the configured device (EHEM_TEST_URL, its TLS mode
 * and pace: ehem_test_options). */
static inline ehem_ctx *hl_ctx(void)
{
    ehem_ctx *ctx = NULL;
    ehem_rc rc = ehem_test_ctx_timeout(&ctx, 120000);
    if (rc != EHEM_OK) {
        fail_msg("context for EHEM_TEST_URL: %s", ehem_rc_str(rc));
    }
    return ctx;
}

static inline const char *hl_pw(void)
{
    return ehem_test_passphrase();
}

/* --- captured streams ----------------------------------------------------- */

typedef struct {
    FILE   *out, *err, *in;
    char   *out_text;     /* stdout, NUL-terminated (binary-safe: out_len) */
    size_t  out_len;
    char   *err_text;
    ehem_ctx *ctx;        /* the run's context */
} hl_run;

static inline char *hl_slurp(FILE *f, size_t *n)
{
    long len;
    char *b;

    fflush(f);
    fseek(f, 0, SEEK_END);
    len = ftell(f);
    rewind(f);
    assert_true(len >= 0);
    b = malloc((size_t)len + 1);
    assert_non_null(b);
    if (len > 0) {
        assert_int_equal(fread(b, 1, (size_t)len, f), (size_t)len);
    }
    b[len] = '\0';
    if (n != NULL) {
        *n = (size_t)len;
    }
    return b;
}

/* Begin a run: a fresh context, tmpfile() stdout / stderr, and `in` /
 * `in_len` as the command's stdin (NULL: an empty one). */
static inline void hl_begin(hl_run *r, const void *in, size_t in_len)
{
    memset(r, 0, sizeof *r);
    r->ctx = hl_ctx();
    r->out = tmpfile();
    r->err = tmpfile();
    r->in  = tmpfile();
    assert_non_null(r->out);
    assert_non_null(r->err);
    assert_non_null(r->in);
    if (in != NULL && in_len > 0) {
        assert_int_equal(fwrite(in, 1, in_len, r->in), in_len);
    }
    rewind(r->in);
}

/* End a run: capture the texts, check the exit code (`got` vs `want`), echo
 * the command's stderr into the test log (never a secret: secret outputs
 * go to stdout or a file), then destroy the context. */
static inline void hl_end(hl_run *r, const char *what, int got, int want)
{
    r->out_text = hl_slurp(r->out, &r->out_len);
    r->err_text = hl_slurp(r->err, NULL);
    ehem_ctx_destroy(r->ctx);
    r->ctx = NULL;
    printf("[%s] exit %d%s\n", what, got, got == want ? "" : " (UNEXPECTED)");
    if (r->err_text[0] != '\0') {
        printf("%s", r->err_text);
        if (r->err_text[strlen(r->err_text) - 1] != '\n') {
            printf("\n");
        }
    }
    fflush(stdout);
    if (got != want) {
        fail_msg("%s: exit %d, expected %d", what, got, want);
    }
}

static inline void hl_done(hl_run *r)
{
    free(r->out_text);
    free(r->err_text);
    fclose(r->out);
    fclose(r->err);
    fclose(r->in);
    if (r->ctx != NULL) {
        ehem_ctx_destroy(r->ctx);
    }
    memset(r, 0, sizeof *r);
}

static inline void hl_expect_in(const char *hay, const char *needle)
{
    if (strstr(hay, needle) == NULL) {
        fail_msg("'%s' lacks '%s'", hay, needle);
    }
}

/* The first line of `s` (without its line end) into buf. */
static inline void hl_first_line(const char *s, char *buf, size_t cap)
{
    size_t n = strcspn(s, "\r\n");
    assert_true(n < cap);
    memcpy(buf, s, n);
    buf[n] = '\0';
}

/* The value of the first "<name>: <value>" line of `s` (blanks after the
 * colon skipped) into buf; fails when there is none. */
static inline void hl_field(const char *s, const char *name, char *buf,
                            size_t cap)
{
    size_t nl = strlen(name);
    const char *p = s;

    while (*p != '\0') {
        if (strncmp(p, name, nl) == 0 && p[nl] == ':') {
            const char *v = p + nl + 1;
            size_t n;
            while (*v == ' ') {
                v++;
            }
            n = strcspn(v, "\r\n");
            assert_true(n < cap);
            memcpy(buf, v, n);
            buf[n] = '\0';
            return;
        }
        p = strchr(p, '\n');
        if (p == NULL) {
            break;
        }
        p++;
    }
    fail_msg("no '%s:' line in '%s'", name, s);
}

/* --- files ---------------------------------------------------------------- */

/* A path of the working directory no earlier call returned, remembered for
 * the teardown: "hemlive-<seconds>-<n>-<tag>.bin". The file does not exist
 * yet (a secret output must be a NEW file). */
static inline const char *hl_path(const char *tag)
{
    static unsigned counter = 0;
    char *p;

    assert_true(hl_g.nfiles < HL_MAX_FILES);
    p = hl_g.files[hl_g.nfiles++];
    snprintf(p, HL_PATH_MAX, "hemlive-%06lu-%u-%s.bin",
             (unsigned long)time(NULL) % 1000000UL, counter++, tag);
    (void)remove(p);
    return p;
}

static inline void hl_write(const char *path, const void *data, size_t n)
{
    FILE *f = fopen(path, "wb");
    assert_non_null(f);
    if (n > 0) {
        assert_int_equal(fwrite(data, 1, n, f), n);
    }
    assert_int_equal(fclose(f), 0);
}

/* A new file holding `data`; returns its path. */
static inline const char *hl_file(const char *tag, const void *data, size_t n)
{
    const char *p = hl_path(tag);
    hl_write(p, data, n);
    return p;
}

/* The bytes of `path` (malloc'd, NUL-terminated; *n the length). */
static inline uint8_t *hl_read(const char *path, size_t *n)
{
    FILE *f = fopen(path, "rb");
    uint8_t *b;

    assert_non_null(f);
    b = (uint8_t *)hl_slurp(f, n);
    fclose(f);
    return b;
}

/* --- keys ----------------------------------------------------------------- */

/* `keys gen TYPE [--mode MODE] --label EHEMTEST-...` through the tool;
 * the new kid into kid[33], tracked for the teardown. */
static inline void hl_keygen(const char *type, const char *mode, char *kid)
{
    hl_run r;
    hem_keys_gen_opts o;
    char label[48];
    int rc;

    ehem_test_label(label, sizeof label);
    hl_begin(&r, NULL, 0);
    memset(&o, 0, sizeof o);
    o.passphrase = hl_pw();
    o.type  = type;
    o.label = label;
    o.mode  = mode;
    o.out   = r.out;
    o.err   = r.err;
    o.check_firmware = true;
    rc = hem_keys_gen_run(r.ctx, &o);
    hl_end(&r, "keys gen", rc, HEM_KEYS_OK);
    hl_first_line(r.out_text, kid, EHEM_KID_HEX_SIZE);
    assert_int_equal((int)strlen(kid), 32);
    ehem_test_track(&hl_g.reg, kid);
    printf("  keys gen %s%s%s -> %s\n", type, mode != NULL ? " --mode " : "",
           mode != NULL ? mode : "", kid);
    hl_done(&r);
}

/* `keys pub KID --raw` through the tool: the public material into buf. */
static inline size_t hl_pub_raw(const char *kid, uint8_t *buf, size_t cap)
{
    hl_run r;
    hem_keys_pub_opts o;
    size_t n;
    int rc;

    hl_begin(&r, NULL, 0);
    memset(&o, 0, sizeof o);
    o.passphrase = hl_pw();
    o.kid    = kid;
    o.format = HEM_KEYS_PUB_RAW;
    o.out    = r.out;
    o.err    = r.err;
    o.check_firmware = true;
    rc = hem_keys_pub_run(r.ctx, &o);
    hl_end(&r, "keys pub --raw", rc, HEM_KEYS_OK);
    n = r.out_len;
    assert_true(n > 0 && n <= cap);
    memcpy(buf, r.out_text, n);
    hl_done(&r);
    return n;
}

/* --- the device policy ---------------------------------------------------- */

/* The device policy (EHEM_POLICY_* bits), read once per binary. */
static inline unsigned hl_policy(void)
{
    if (!hl_g.policy_read) {
        ehem_ctx *ctx = hl_ctx();
        ehem_config_info *cfg = NULL;

        assert_int_equal(ehem_login(ctx, hl_pw()), EHEM_OK);
        assert_int_equal(ehem_system_config(ctx, &cfg), EHEM_OK);
        hl_g.policy = cfg->has_policy ? cfg->policy : 0u;
        hl_g.policy_read = 1;
        printf("[policy] the device policy: 0x%x%s\n", hl_g.policy,
               cfg->has_policy ? "" : " (not reported)");
        ehem_system_config_free(cfg);
        ehem_ctx_destroy(ctx);
    }
    return hl_g.policy;
}

/* --- setup / teardown / main ---------------------------------------------- */

static inline int hl_setup(void **state)
{
    (void)state;
    memset(&hl_g, 0, sizeof hl_g);
    return 0;
}

/* Delete every tracked key (pass or fail) and remove every file. */
static inline int hl_teardown(void **state)
{
    size_t i;

    (void)state;
    if (hl_g.reg.count > 0) {
        ehem_ctx *ctx = NULL;
        if (ehem_test_ctx(&ctx) == EHEM_OK &&
            ehem_login(ctx, hl_pw()) == EHEM_OK) {
            ehem_test_cleanup(ctx, &hl_g.reg);
        }
        ehem_ctx_destroy(ctx);
    }
    for (i = 0; i < hl_g.nfiles; i++) {
        (void)remove(hl_g.files[i]);
    }
    return 0;
}

/* The top of a live test's main(): the SDK harness gate (EHEM_TEST_URL
 * unset -> skip 77; the 1.3.x firmware gate) and the passphrase (unset ->
 * skip 77). */
static inline void hl_require_integration(const char *name)
{
    ehem_require_test_url();
    if (hl_pw() == NULL || hl_pw()[0] == '\0') {
        fprintf(stderr, "%s: EHEM_TEST_PASSPHRASE not set - skipping\n", name);
        exit(EHEM_SKIP_EXIT);
    }
}

static inline int hl_finish(int failed)
{
    ehem_global_cleanup();
    return failed;
}

/* main()'s group run: ehem_global_init, the tests with hl_setup /
 * hl_teardown, ehem_global_cleanup. */
#define HL_RUN_GROUP(tests)                                              \
    (ehem_global_init() != EHEM_OK                                       \
         ? 1                                                             \
         : hl_finish(cmocka_run_group_tests((tests), hl_setup, hl_teardown)))

#endif /* HEM_LIVE_H */
