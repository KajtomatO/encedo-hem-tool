/*
 * test_kdf_tool.c — hem-tool `kdf KID` (hem-tool-core kdf_cmd.c) driven
 * offline through the fake transport, with the firmware 1.3.x reply {okm}
 * shaped as the SDK's tests/unit/test_kdf.c okm_reply.
 *
 * verifies: REQ-TOOL-047 (`--salt hex:0102 --info text:app` sends exactly
 *           {kid, alg:"HKDF", len:32, salt, info}; `--alg SP800-108 --len
 *           64 --info hex:00` {kid, alg:"SP800-108", len:64, info}; no salt /
 *           info member when absent; stdout base64 + newline, --hex, --raw
 *           [exactly N bytes], --out [stdout empty, a new 0600 file];
 *           --len 15 / 129 / x, --alg hkdf, --salt with SP800-108, an info
 *           starting "encedo-", an unprefixed --info, --hex --raw, an
 *           existing --out -> 2 with zero requests; --len 16 / 128 and
 *           --info text:encedo are sent; device 400 -> 1 naming HMAC SHA2,
 *           404 -> 1 naming the KID, 406 -> 1, 409 -> 16; one login),
 *           REQ-TOOL-037 (a device 400 is exit 1, not 2),
 *           REQ-TOOL-038 (the derived bytes: new file only, the terminal
 *           warning, no secret on stderr),
 *           REQ-TOOL-040 (--salt b64:AAE and --info app refused, the latter
 *           naming text:app; 129 bytes by file: refused, 128 sent)
 */
#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L   /* umask, mode_t under -std=c99 */
#endif

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <cmocka.h>

#ifndef _WIN32
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#endif

#include "ehem/ehem.h"
#include "ehem/auth.h"
#include "ehem/crypto.h"
#include "kdf_cmd.h"
#include "secret_out.h"
#include "proto_auth.h"
#include "ejwt.h"
#include "transport.h"
#include "fake_transport.h"
#include "tool_auth.h"
#include "fixtures/ejwt_login_vector.h"
#include "scope_claim.h"

#define CHALLENGE_JSON \
    "{\"eid\":\"" EJWT_FX_EID "\",\"spk\":\"" EJWT_FX_SPK "\"," \
    "\"jti\":\"" EJWT_FX_JTI "\",\"exp\":2000000000,\"lbl\":\"alice\"}"

#define KID "09bd0958e1499ecfd51ea62a3f49a84c"
#define KDF_PATH "/api/crypto/kdf"
#define OKM_SEED 0x5a

static int64_t g_now;
static int64_t test_now_fn(void) { return g_now; }

static void fill(uint8_t *p, size_t n, uint8_t seed)
{
    size_t i;
    for (i = 0; i < n; i++) {
        p[i] = (uint8_t)(seed + i * 13u);
    }
}

static char *b64_of(const uint8_t *p, size_t n)
{
    size_t cap = ehem_b64_std_encoded_len(n) + 1;
    char *s = malloc(cap);
    assert_non_null(s);
    assert_int_not_equal(ehem_b64_std_encode(p, n, s, cap), (size_t)-1);
    return s;
}

static char *slurp(FILE *f, size_t *n)
{
    long len;
    char *b;
    fflush(f);
    fseek(f, 0, SEEK_END);
    len = ftell(f);
    rewind(f);
    b = malloc((size_t)len + 1);
    assert_non_null(b);
    assert_int_equal(fread(b, 1, (size_t)len, f), (size_t)len);
    b[len] = '\0';
    if (n != NULL) {
        *n = (size_t)len;
    }
    return b;
}

static char g_dir[256];

static const char *path_in_dir(const char *name, char *buf, size_t cap)
{
    snprintf(buf, cap, "%s/hem-kdf-%s", g_dir, name);
    return buf;
}

static void write_path(const char *path, const void *data, size_t n)
{
    FILE *f = fopen(path, "wb");
    assert_non_null(f);
    if (n > 0) {
        assert_int_equal(fwrite(data, 1, n, f), n);
    }
    fclose(f);
}

typedef struct {
    ehem_transport *fake;
    ehem_ctx       *ctx;
    FILE           *out, *err;
    int             ret;
    char           *stdout_text;
    size_t          stdout_len;
    char           *stderr_text;
    char            body[1024];
    size_t          requests;
} run_t;

static void push(ehem_transport *f, long status, const char *body)
{
    assert_int_equal(fake_transport_push_response(f, EHEM_OK, status, body),
                     0);
}

static void push_login(ehem_transport *f)
{
    char payload[96], seg[160], resp[768];
    int m;
    size_t sn;
    push(f, 200, CHALLENGE_JSON);
    m = snprintf(payload, sizeof payload, "{\"exp\":%lld,\"k\":\"st\"}",
                 (long long)(EJWT_FX_NOW + 100000));
    sn = ehem_b64url_encode((const uint8_t *)payload, (size_t)m, seg,
                            sizeof seg);
    assert_int_not_equal(sn, (size_t)-1);
    snprintf(resp, sizeof resp, "{\"token\":\"hdr.%s.sig\"}", seg);
    push(f, 200, resp);
}

/* Run `kdf` with `o` (out / err filled in here). `reply_status` 0 = no
 * device answer scripted (a usage run); 200 = an {okm} of `okm_len`
 * pattern bytes; anything else that status. */
static void run(run_t *r, hem_kdf_opts *o, long reply_status, size_t okm_len)
{
    ehem_options opts;
    memset(r, 0, sizeof *r);
    g_now = EJWT_FX_NOW;
    ehem_auth_test_set_clock(test_now_fn);
    ehem_auth_test_set_kdf_iters(1000);
    r->fake = fake_transport_new();
    assert_non_null(r->fake);
    ehem_options_init(&opts);
    opts.transport = r->fake;
    assert_int_equal(ehem_ctx_create("https://hem.local", &opts, &r->ctx),
                     EHEM_OK);
    r->out = tmpfile();
    r->err = tmpfile();
    assert_non_null(r->out);
    assert_non_null(r->err);
    if (reply_status != 0) {
        push_login(r->fake);
        if (reply_status == 200) {
            uint8_t okm[128];
            char *b, reply[256];
            fill(okm, okm_len, OKM_SEED);
            b = b64_of(okm, okm_len);
            snprintf(reply, sizeof reply, "{\"okm\":\"%s\"}", b);
            free(b);
            push(r->fake, 200, reply);
        } else {
            push(r->fake, reply_status, "{}");
        }
    }
    if (o->passphrase == NULL && !o->mobile) {
        o->passphrase = EJWT_FX_PASSPHRASE;
    }
    if (o->kid == NULL) {
        o->kid = KID;
    }
    o->out = r->out;
    o->err = r->err;
    r->ret = hem_kdf_run(r->ctx, o);
    r->stdout_text = slurp(r->out, &r->stdout_len);
    r->stderr_text = slurp(r->err, NULL);
    r->requests = fake_transport_request_count(r->fake);
    if (r->requests >= 3) {
        const fake_captured_request *q = fake_transport_request(r->fake, 2);
        assert_string_equal(q->path, KDF_PATH);
        snprintf(r->body, sizeof r->body, "%s", (const char *)q->body);
    }
}

static void done(run_t *r)
{
    free(r->stdout_text);
    free(r->stderr_text);
    fclose(r->out);
    fclose(r->err);
    ehem_ctx_destroy(r->ctx);
    fake_transport_free(r->fake);
}

static void test_kdf_bodies_and_outputs(void **state)
{
    run_t r;
    hem_kdf_opts o;
    uint8_t okm[128];
    char *want, claim[128];
    (void)state;
    fill(okm, sizeof okm, OKM_SEED);

    /* HKDF (default), salt + info, len 32: base64 + newline. */
    memset(&o, 0, sizeof o);
    o.salt = "hex:0102";
    o.info = "text:app";
    run(&r, &o, 200, 32);
    assert_int_equal(r.ret, HEM_KDF_OK);
    assert_string_equal(r.body, "{\"kid\":\"" KID "\",\"alg\":\"HKDF\","
                                "\"len\":32,\"salt\":\"AQI=\",\"info\":"
                                "\"YXBw\"}");
    want = b64_of(okm, 32);
    assert_int_equal(r.stdout_len, strlen(want) + 1);
    assert_memory_equal(r.stdout_text, want, strlen(want));
    assert_null(strstr(r.stderr_text, want));      /* no secret on stderr */
    free(want);
    assert_int_equal((int)count_token_posts(r.fake), 1);
    scope_claim_of(r.fake, 1, claim, sizeof claim);
    assert_string_equal(claim, "\"keymgmt:use:" KID "\"");
    done(&r);

    /* SP800-108, len 64, info hex:00: no salt member; --hex. */
    memset(&o, 0, sizeof o);
    o.alg = "SP800-108";
    o.len = "64";
    o.info = "hex:00";
    o.hex = true;
    run(&r, &o, 200, 64);
    assert_int_equal(r.ret, HEM_KDF_OK);
    assert_string_equal(r.body, "{\"kid\":\"" KID "\",\"alg\":\"SP800-108\","
                                "\"len\":64,\"info\":\"AA==\"}");
    assert_int_equal((int)r.stdout_len, 129);
    assert_int_equal(r.stdout_text[128], '\n');
    {
        char hex[3];
        snprintf(hex, sizeof hex, "%02x", okm[0]);
        assert_memory_equal(r.stdout_text, hex, 2);
    }
    done(&r);

    /* No salt / info: neither member; --raw: exactly N bytes. */
    memset(&o, 0, sizeof o);
    o.len = "16";
    o.raw = true;
    run(&r, &o, 200, 16);
    assert_int_equal(r.ret, HEM_KDF_OK);
    assert_string_equal(r.body, "{\"kid\":\"" KID "\",\"alg\":\"HKDF\","
                                "\"len\":16}");
    assert_int_equal((int)r.stdout_len, 16);
    assert_memory_equal(r.stdout_text, okm, 16);
    done(&r);

    /* The boundaries 128 and an info "encedo" (not the reserved prefix). */
    memset(&o, 0, sizeof o);
    o.len = "128";
    o.info = "text:encedo";
    run(&r, &o, 200, 128);
    assert_int_equal(r.ret, HEM_KDF_OK);
    assert_non_null(strstr(r.body, "\"len\":128"));
    assert_non_null(strstr(r.body, "\"info\":\"ZW5jZWRv\""));
    done(&r);
}

static int tty_yes(FILE *f) { (void)f; return 1; }

static void test_kdf_secret_output(void **state)
{
    run_t r;
    hem_kdf_opts o;
    uint8_t okm[32];
    char path[300];
    FILE *f;
    uint8_t got[64];
    size_t n;
    (void)state;
    fill(okm, sizeof okm, OKM_SEED);

    path_in_dir("okm.bin", path, sizeof path);
    remove(path);
    memset(&o, 0, sizeof o);
    o.out_path = path;
#ifndef _WIN32
    {
        mode_t old = umask(0);
        run(&r, &o, 200, 32);
        umask(old);
    }
    {
        struct stat st;
        assert_int_equal(stat(path, &st), 0);
        assert_int_equal((int)(st.st_mode & 0777), 0600);
    }
#else
    run(&r, &o, 200, 32);
#endif
    assert_int_equal(r.ret, HEM_KDF_OK);
    assert_int_equal((int)r.stdout_len, 0);
    done(&r);
    f = fopen(path, "rb");
    assert_non_null(f);
    n = fread(got, 1, sizeof got, f);
    fclose(f);
    assert_int_equal((int)n, 32);
    assert_memory_equal(got, okm, 32);

    /* the same path again: it exists - 2, zero requests, unchanged */
    memset(&o, 0, sizeof o);
    o.out_path = path;
    run(&r, &o, 0, 0);
    assert_int_equal(r.ret, HEM_KDF_USAGE);
    assert_int_equal((int)r.requests, 0);
    assert_non_null(strstr(r.stderr_text, "new file only"));
    done(&r);
    remove(path);

    /* a terminal: one warning line first */
    memset(&o, 0, sizeof o);
    hem_secret_set_tty_hook(tty_yes);
    run(&r, &o, 200, 32);
    hem_secret_set_tty_hook(NULL);
    assert_int_equal(r.ret, HEM_KDF_OK);
    assert_non_null(strstr(r.stderr_text, "warning: the derived key material "
                                          "is secret key material"));
    done(&r);
}

static void usage_case(hem_kdf_opts *o, const char *needle)
{
    run_t r;
    o->check_firmware = true;     /* the local checks come first */
    run(&r, o, 0, 0);
    assert_int_equal(r.ret, HEM_KDF_USAGE);
    assert_int_equal((int)r.requests, 0);
    if (needle != NULL && strstr(r.stderr_text, needle) == NULL) {
        fail_msg("'%s' lacks '%s'", r.stderr_text, needle);
    }
    done(&r);
}

static void test_kdf_usage(void **state)
{
    hem_kdf_opts o;
    char path[300], spec[320];
    static uint8_t blob[129];
    run_t r;
    (void)state;

#define RESET() memset(&o, 0, sizeof o)
    RESET(); o.len = "15";            usage_case(&o, "16..128");
    RESET(); o.len = "129";           usage_case(&o, "16..128");
    RESET(); o.len = "x";             usage_case(&o, "16..128");
    RESET(); o.len = "";              usage_case(&o, "16..128");
    RESET(); o.alg = "hkdf";          usage_case(&o, "HKDF or SP800-108");
    RESET(); o.alg = "SP800-108"; o.salt = "text:s";
    usage_case(&o, "no salt");
    RESET(); o.info = "text:encedo-x"; usage_case(&o, "encedo-");
    RESET(); o.info = "app";          usage_case(&o, "text:app");
    RESET(); o.salt = "b64:AAE";      usage_case(&o, "--salt");
    RESET(); o.hex = true; o.raw = true; usage_case(&o, "mutually exclusive");
    RESET(); o.out_path = "x"; o.raw = true; usage_case(&o, "mutually exclusive");
    RESET(); o.kid = "123";           usage_case(&o, "32 hex");
    /* 129 bytes by file: refused, 128 sent */
    fill(blob, sizeof blob, 7);
    path_in_dir("salt.bin", path, sizeof path);
    write_path(path, blob, 129);
    snprintf(spec, sizeof spec, "file:%s", path);
    RESET(); o.salt = spec;           usage_case(&o, "longer than 128");
    RESET(); o.info = spec;           usage_case(&o, "longer than 128");
    write_path(path, blob, 128);
    RESET(); o.salt = spec; o.info = spec;
    run(&r, &o, 200, 32);
    assert_int_equal(r.ret, HEM_KDF_OK);
    done(&r);
    remove(path);
#undef RESET
}

static int status_case(long status, char **err)
{
    run_t r;
    hem_kdf_opts o;
    int ret;
    memset(&o, 0, sizeof o);
    run(&r, &o, status, 0);
    ret = r.ret;
    assert_int_equal((int)r.stdout_len, 0);
    *err = r.stderr_text;
    r.stderr_text = NULL;
    done(&r);
    return ret;
}

static void test_kdf_statuses(void **state)
{
    char *err;
    (void)state;
    assert_int_equal(status_case(400, &err), HEM_KDF_RUNTIME);   /* not 2 */
    assert_non_null(strstr(err, "HMAC SHA2-256 / SHA2-384 / SHA2-512"));
    free(err);
    assert_int_equal(status_case(404, &err), HEM_KDF_RUNTIME);
    assert_non_null(strstr(err, "key not found: " KID));
    free(err);
    assert_int_equal(status_case(406, &err), HEM_KDF_RUNTIME);
    free(err);
    assert_int_equal(status_case(409, &err), HEM_TOOL_EXIT_STATE);
    free(err);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_kdf_bodies_and_outputs),
        cmocka_unit_test(test_kdf_secret_output),
        cmocka_unit_test(test_kdf_usage),
        cmocka_unit_test(test_kdf_statuses),
    };
    const char *tmp = getenv("TMPDIR");
    snprintf(g_dir, sizeof g_dir, "%s", (tmp != NULL && tmp[0] != '\0')
                                            ? tmp : ".");
    return cmocka_run_group_tests(tests, NULL, NULL);
}
