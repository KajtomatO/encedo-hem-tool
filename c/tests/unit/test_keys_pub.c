/*
 * test_keys_pub.c — hem-tool `keys pub` (hem-tool-core hem_keys_pub_run)
 * driven offline through the fake transport.
 *
 * verifies: REQ-TOOL-007 (asymmetric key prints type + classification +
 *           base64 material; --hex switches encoding; --raw emits exactly
 *           the material bytes and nothing else; CERT/DER_PKEY prints der;
 *           symmetric prints "no material" and exits 0; malformed kid /
 *           missing passphrase → exit 2 with NO transport traffic; 404 →
 *           exit 1 naming the kid (firmware 1.3.x: 404 = not found; 406 is
 *           a storage failure, 409 a state refusal - both exit 1 with the
 *           SDK's report); read-only — auth + get only. The scripted
 *           records are firmware 1.3.x get replies: {created, type (flag
 *           set), label, descr, updated, pubkey | der}.)
 *
 * Output captured via portable tmpfile() (the M2-070 MinGW lesson); login
 * fixtures mirror test_keys.c.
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
#include "keys.h"
#include "proto_auth.h"
#include "ejwt.h"
#include "transport.h"
#include "fake_transport.h"
#include "tool_auth.h"
#include "fixtures/ejwt_login_vector.h"
#include "fixtures/cert_fixture.h"

#define CHALLENGE_JSON \
    "{\"eid\":\"" EJWT_FX_EID "\",\"spk\":\"" EJWT_FX_SPK "\"," \
    "\"jti\":\"" EJWT_FX_JTI "\",\"exp\":2000000000,\"lbl\":\"alice\"}"

#define FAST_KDF_ITERS 1000

static int64_t g_now;
static int64_t test_now_fn(void) { return g_now; }

static void set_now(int64_t now)
{
    g_now = now;
    ehem_auth_test_set_clock(test_now_fn);
    ehem_auth_test_set_kdf_iters(FAST_KDF_ITERS);
}

static ehem_ctx *ctx_with(ehem_transport *fake)
{
    ehem_options opts;
    ehem_ctx *ctx = NULL;
    ehem_options_init(&opts);
    opts.transport = fake;
    assert_int_equal(ehem_ctx_create("https://hem.local", &opts, &ctx), EHEM_OK);
    return ctx;
}

static void push_login(ehem_transport *fake)
{
    char payload[96], seg[160], resp[768];
    int m;
    size_t sn;
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  CHALLENGE_JSON), 0);
    m = snprintf(payload, sizeof payload, "{\"exp\":%lld,\"k\":\"kp\"}",
                 (long long)(EJWT_FX_NOW + 100000));
    sn = ehem_b64url_encode((const uint8_t *)payload, (size_t)m, seg, sizeof seg);
    assert_int_not_equal(sn, (size_t)-1);
    snprintf(resp, sizeof resp, "{\"token\":\"hdr.%s.sig\"}", seg);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, resp), 0);
}

/* Read a captured FILE back into buf (NUL-terminated); returns length. */
static size_t slurp(FILE *f, char *buf, size_t cap)
{
    size_t n;
    rewind(f);
    n = fread(buf, 1, cap - 1, f);
    buf[n] = '\0';
    return n;
}

#define TEST_KID "09bd0958e1499ecfd51ea62a3f49a84c"

/* A 32-byte public key: {0x04,0x05,0x0b,0x0c, 0x10..0x2b}. */
#define PUB32_B64 "BAULDBAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKis="
#define PUB32_HEX "04050b0c101112131415161718191a1b1c1d1e1f202122232425262728292a2b"

/* Firmware 1.3.x get replies (SDK test_keymgmt.c test_get_asymmetric,
 * test_get_cert, test_get_symmetric): an attested Ed25519 key pair, the TLS
 * certificate (CERT,GENERIC_DER with der), an AES key, an imported X25519
 * public key (a paired phone's ECDH,CURVE25519 record). */
static const char GET_ED[] =
    "{\"created\":1717000000,\"type\":\"ATT,PKEY,ExDSA,ED25519\","
    "\"label\":\"k1\",\"updated\":1717000000,\"pubkey\":\"" PUB32_B64 "\"}";
static const char GET_CERT[] =
    "{\"created\":1794822410,\"type\":\"CERT,GENERIC_DER\","
    "\"label\":\"TLS Certificate\",\"descr\":\"RE5TOm15LmVuY2UuZG8=\","
    "\"updated\":1794822410,\"der\":\"" EHEM_FX_LEAF_B64 "\"}";
static const char GET_AES[] =
    "{\"created\":5,\"type\":\"ATT,AES256\",\"label\":\"aes\",\"updated\":5}";
static const char GET_X25519_FLAGS[] =
    "{\"created\":1794823000,\"type\":\"ECDH,CURVE25519\","
    "\"label\":\"Pixel 8 (Android)\",\"descr\":\"RVhUQUlE\","
    "\"updated\":1794823000,\"pubkey\":\"" PUB32_B64 "\"}";

/* Run hem_keys_pub_run against one scripted get response; returns exit code,
 * captures out/err. */
static int run_pub(const char *get_resp, hem_keys_pub_format format,
                   const char *kid, const char *passphrase,
                   char *out_buf, size_t out_cap,
                   size_t *out_len, size_t *request_count)
{
    ehem_transport *fake = fake_transport_new();
    FILE *out = tmpfile();
    FILE *errf = tmpfile();
    hem_keys_pub_opts o;
    int ret;

    assert_non_null(fake);
    assert_non_null(out);
    assert_non_null(errf);
    set_now(EJWT_FX_NOW);
    if (get_resp != NULL) {
        push_login(fake);
        assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                      get_resp), 0);
    }

    ehem_ctx *ctx = ctx_with(fake);
    memset(&o, 0, sizeof o);
    o.passphrase = passphrase;
    o.kid = kid;
    o.format = format;
    o.out = out;
    o.err = errf;

    ret = hem_keys_pub_run(ctx, &o);
    if (out_buf != NULL) {
        size_t n = slurp(out, out_buf, out_cap);
        if (out_len != NULL) {
            *out_len = n;
        }
    }
    if (request_count != NULL) {
        *request_count = fake_transport_request_count(fake);
    }

    fclose(out);
    fclose(errf);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
    return ret;
}

/* -------------------------------------------------------------------------- */

static void test_pub_asymmetric_b64(void **state)
{
    (void)state;
    char out[1024];
    size_t requests = 0;

    assert_int_equal(run_pub(GET_ED, HEM_KEYS_PUB_B64, TEST_KID,
                             EJWT_FX_PASSPHRASE, out, sizeof out, NULL,
                             &requests), HEM_KEYS_OK);
    assert_non_null(strstr(out, "kid:      " TEST_KID));
    assert_non_null(strstr(out, "type:     ATT,PKEY,ExDSA,ED25519"));
    assert_non_null(strstr(out, "family:   ED25519"));
    assert_non_null(strstr(out, "modes:    ExDSA"));
    assert_non_null(strstr(out, "updated:  1717000000"));
    assert_non_null(strstr(out, "pubkey:   " PUB32_B64));
    /* Read-only: challenge GET + token POST + get GET, nothing else. */
    assert_int_equal((int)requests, 3);
}

static void test_pub_hex_and_flag_set(void **state)
{
    (void)state;
    char out[1024];

    assert_int_equal(run_pub(GET_X25519_FLAGS, HEM_KEYS_PUB_HEX, TEST_KID,
                             EJWT_FX_PASSPHRASE, out, sizeof out, NULL, NULL),
                     HEM_KEYS_OK);
    assert_non_null(strstr(out, "type:     ECDH,CURVE25519"));
    assert_non_null(strstr(out, "family:   CURVE25519"));
    assert_non_null(strstr(out, "modes:    ECDH"));
    assert_non_null(strstr(out, "pubkey:   " PUB32_HEX));
}

static void test_pub_raw_bytes_only(void **state)
{
    (void)state;
    char out[64];
    size_t n = 0;
    static const uint8_t raw[4] = { 0x04, 0x05, 0x0b, 0x0c };

    assert_int_equal(run_pub(GET_ED, HEM_KEYS_PUB_RAW, TEST_KID,
                             EJWT_FX_PASSPHRASE, out, sizeof out, &n, NULL),
                     HEM_KEYS_OK);
    /* Exactly the material bytes — no prose, no trailing newline. */
    assert_int_equal((int)n, 32);
    assert_memory_equal(out, raw, 4);
    assert_int_equal((unsigned char)out[31], 0x2b);
}

static void test_pub_cert_der(void **state)
{
    (void)state;
    char out[1024];

    assert_int_equal(run_pub(GET_CERT, HEM_KEYS_PUB_B64, TEST_KID,
                             EJWT_FX_PASSPHRASE, out, sizeof out, NULL, NULL),
                     HEM_KEYS_OK);
    assert_non_null(strstr(out, "family:   CERT"));
    assert_non_null(strstr(out, "der:      " EHEM_FX_LEAF_B64));
}

static void test_pub_symmetric_no_material(void **state)
{
    (void)state;
    char out[1024];
    size_t n = 0;

    assert_int_equal(run_pub(GET_AES, HEM_KEYS_PUB_B64, TEST_KID,
                             EJWT_FX_PASSPHRASE, out, sizeof out, NULL, NULL),
                     HEM_KEYS_OK);
    assert_non_null(strstr(out, "family:   AES256"));
    assert_non_null(strstr(out, "material: (none"));

    /* Raw mode with no material: empty stdout, still exit 0. */
    assert_int_equal(run_pub(GET_AES, HEM_KEYS_PUB_RAW, TEST_KID,
                             EJWT_FX_PASSPHRASE, out, sizeof out, &n, NULL),
                     HEM_KEYS_OK);
    assert_int_equal((int)n, 0);
}

static void test_pub_usage_errors_no_io(void **state)
{
    (void)state;
    size_t requests = 99;

    /* Missing passphrase → usage, no traffic. */
    assert_int_equal(run_pub(NULL, HEM_KEYS_PUB_B64, TEST_KID, NULL,
                             NULL, 0, NULL, &requests), HEM_KEYS_USAGE);
    assert_int_equal((int)requests, 0);

    /* Missing / malformed kid → usage, no traffic. */
    assert_int_equal(run_pub(NULL, HEM_KEYS_PUB_B64, NULL, EJWT_FX_PASSPHRASE,
                             NULL, 0, NULL, &requests), HEM_KEYS_USAGE);
    assert_int_equal((int)requests, 0);
    assert_int_equal(run_pub(NULL, HEM_KEYS_PUB_B64, "definitely-not-a-kid",
                             EJWT_FX_PASSPHRASE, NULL, 0, NULL, &requests),
                     HEM_KEYS_USAGE);
    assert_int_equal((int)requests, 0);
}

static void test_pub_not_found(void **state)
{
    (void)state;
    ehem_transport *fake = fake_transport_new();
    FILE *out = tmpfile();
    FILE *errf = tmpfile();
    hem_keys_pub_opts o;
    char err_buf[2048];

    assert_non_null(fake);
    assert_non_null(out);
    assert_non_null(errf);
    set_now(EJWT_FX_NOW);
    push_login(fake);
    /* Firmware 1.3.x: no record → 404 (empty body); 406 = a storage /
     * CRC failure; 409 = a state refusal. One cached token serves all. */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 404, NULL), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 406, NULL), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 409, NULL), 0);

    ehem_ctx *ctx = ctx_with(fake);
    memset(&o, 0, sizeof o);
    o.passphrase = EJWT_FX_PASSPHRASE;
    o.kid = TEST_KID;
    o.out = out;
    o.err = errf;

    assert_int_equal(hem_keys_pub_run(ctx, &o), HEM_KEYS_RUNTIME);
    slurp(errf, err_buf, sizeof err_buf);
    assert_non_null(strstr(err_buf, "key not found: " TEST_KID));

    rewind(errf);
    assert_int_equal(hem_keys_pub_run(ctx, &o), HEM_KEYS_RUNTIME);
    slurp(errf, err_buf, sizeof err_buf);
    assert_non_null(strstr(err_buf, "EHEM_ERR_DEVICE"));
    assert_null(strstr(err_buf, "key not found"));

    /* verifies: REQ-TOOL-032 - a 409 is the device-state exit 16. */
    rewind(errf);
    assert_int_equal(hem_keys_pub_run(ctx, &o), HEM_TOOL_EXIT_STATE);
    slurp(errf, err_buf, sizeof err_buf);
    assert_non_null(strstr(err_buf, "EHEM_ERR_STATE"));
    assert_non_null(strstr(err_buf, "hem-tool status"));

    fclose(out);
    fclose(errf);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_pub_asymmetric_b64),
        cmocka_unit_test(test_pub_hex_and_flag_set),
        cmocka_unit_test(test_pub_raw_bytes_only),
        cmocka_unit_test(test_pub_cert_der),
        cmocka_unit_test(test_pub_symmetric_no_material),
        cmocka_unit_test(test_pub_usage_errors_no_io),
        cmocka_unit_test(test_pub_not_found),
    };
    if (ehem_global_init() != EHEM_OK) {
        return 1;
    }
    int failed = cmocka_run_group_tests(tests, NULL, NULL);
    ehem_global_cleanup();
    return failed;
}
