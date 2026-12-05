/*
 * test_tool_order.c — the order of a command's first steps, on the run
 * functions the CLI calls with check_firmware set (main.c): every local
 * check, then the credential check, then the firmware check, then the
 * login - so a usage error sends NOTHING, not even GET /api/system/version.
 *
 * verifies: REQ-TOOL-031 (the firmware check runs after the local checks;
 *           a device on firmware 1.2.2 -> exit 15 after that one request),
 *           REQ-TOOL-033 ("Order": a usage error never costs a request or
 *           a push; --mobile: one ext/request naming the command's scope),
 *           REQ-TOOL-009 (keys gen: a bad mode / label / descr -> exit 2
 *           with zero transport calls; --mobile: one push, keymgmt:gen),
 *           REQ-TOOL-010 (random 0 -> exit 2, zero calls; --mobile: one
 *           push, keymgmt:search - test_random_mobile_one_push),
 *           REQ-TOOL-011 (keys update without a field -> 2, zero calls),
 *           REQ-TOOL-012 (logs get 1234 -> exit 2 with zero requests; a bad
 *           --challenge -> 2, nothing sent),
 *           REQ-TOOL-021 / REQ-TOOL-034 (init-device: an unknown policy, a
 *           bad storage mode, no master source -> 2, zero requests),
 *           REQ-TOOL-022 (wipe-device --mobile -> 2, zero requests),
 *           REQ-TOOL-016 (ext login: a --scope outside the grammar -> 2,
 *           zero requests, no "Push sent" line),
 *           REQ-TOOL-054 / REQ-TOOL-047 (config, kdf: no credential -> 2
 *           with zero requests - the firmware check waits for it; kdf
 *           --mobile: one confirmation naming the key)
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
#include "proto_auth.h"
#include "ejwt.h"
#include "transport.h"
#include "fake_transport.h"
#include "fixtures/ejwt_login_vector.h"

#include "config_cmd.h"
#include "ext_cmd.h"
#include "init_cmd.h"
#include "kdf_cmd.h"
#include "keys.h"
#include "logs.h"
#include "random.h"
#include "sign.h"
#include "tool_auth.h"
#include "wipe.h"

#define KID     "09bd0958e1499ecfd51ea62a3f49a84c"
#define NEW_KID "a1b2c3d4e5f60718293a4b5c6d7e8f90"
#define B64_32  "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
#define VERSION_122 "{\"hwv\":\"PPA rev 2.2\",\"fwv\":\"Encedo nGINE FW " \
                    "v1.2.2\",\"blv\":\"Encedo nGINE BL v1.1.0\"}"

static int64_t g_now;
static int64_t test_now_fn(void) { return g_now; }

typedef struct {
    ehem_transport *fake;
    ehem_ctx       *ctx;
    FILE           *out, *err;
} env_t;

static void env_open(env_t *e, int mobile)
{
    ehem_options opts;
    g_now = EJWT_FX_NOW;
    ehem_auth_test_set_clock(test_now_fn);
    ehem_auth_test_set_kdf_iters(1000);
    e->fake = fake_transport_new();
    assert_non_null(e->fake);
    ehem_options_init(&opts);
    opts.transport = e->fake;
    if (mobile) {
        opts.confirm_timeout_ms = 2000;
    }
    e->ctx = NULL;
    assert_int_equal(ehem_ctx_create("https://hem.local", &opts, &e->ctx),
                     EHEM_OK);
    e->out = tmpfile();
    e->err = tmpfile();
    assert_non_null(e->out);
    assert_non_null(e->err);
}

static void env_close(env_t *e)
{
    fclose(e->out);
    fclose(e->err);
    ehem_ctx_destroy(e->ctx);
    fake_transport_free(e->fake);
}

static size_t requests(env_t *e)
{
    return fake_transport_request_count(e->fake);
}

static void push(env_t *e, long status, const char *body)
{
    assert_int_equal(fake_transport_push_response(e->fake, EHEM_OK, status,
                                                  body), 0);
}

/* Everything written to `f` so far (static buffer). */
static const char *text_of(FILE *f)
{
    static char buf[4096];
    size_t n;
    fflush(f);
    rewind(f);
    n = fread(buf, 1, sizeof buf - 1, f);
    buf[n] = '\0';
    return buf;
}

/* One mobile bearer acquisition: broker session, device ext/request (the
 * push), broker event/new, event/check with the authreply, ext/token. */
static void push_mobile_acquisition(env_t *e)
{
    char payload[64], seg[128], reply[512];
    int m = snprintf(payload, sizeof payload, "{\"exp\":%lld}",
                     (long long)9000000000LL);
    size_t sn = ehem_b64url_encode((const uint8_t *)payload, (size_t)m,
                                   seg, sizeof seg);
    assert_int_not_equal(sn, (size_t)-1);
    push(e, 200, "{\"epk\":\"" B64_32 "\"}");
    push(e, 200, "{\"authreq\":\"a.b.c\",\"epk\":\"" B64_32 "\"}");
    push(e, 200, "{\"eventid\":\"EV-1\"}");
    push(e, 200, "{\"authreply\":\"ar.j.w\"}");
    snprintf(reply, sizeof reply, "{\"token\":\"hdr.%s.sig\"}", seg);
    push(e, 200, reply);
}

/* The number of ext/request calls (pushes); every one must name `scope`. */
static size_t pushes_naming(env_t *e, const char *scope)
{
    size_t i, n = 0;
    for (i = 0; i < requests(e); i++) {
        const fake_captured_request *r = fake_transport_request(e->fake, i);
        if (r != NULL && strcmp(r->path, "/api/auth/ext/request") == 0) {
            assert_non_null(r->body);
            assert_non_null(strstr((const char *)r->body, scope));
            n++;
        }
    }
    return n;
}

/* --- the gate itself ------------------------------------------------------ */

static void test_gate(void **state)
{
    env_t e;
    (void)state;

    env_open(&e, 0);
    /* Not asked, or no credential: nothing sent. */
    assert_int_equal(hem_tool_firmware_gate(e.ctx, false, "pw", false, e.err),
                     0);
    assert_int_equal(hem_tool_firmware_gate(e.ctx, true, NULL, false, e.err),
                     0);
    assert_int_equal((int)requests(&e), 0);
    /* A credential: one version read; 1.2.2 -> 15 with the 1.3.0 pointer. */
    push(&e, 200, VERSION_122);
    assert_int_equal(hem_tool_firmware_gate(e.ctx, true, "pw", false, e.err),
                     HEM_TOOL_EXIT_FIRMWARE);
    assert_int_equal((int)requests(&e), 1);
    assert_string_equal(fake_transport_request(e.fake, 0)->path,
                        "/api/system/version");
    assert_non_null(strstr(text_of(e.err), "use hem-tool 1.3.0"));
    env_close(&e);
}

/* --- random ---------------------------------------------------------------- */

static void random_opts(hem_random_opts *o, env_t *e, const char *count)
{
    memset(o, 0, sizeof *o);
    o->passphrase = EJWT_FX_PASSPHRASE;
    o->count_arg = count;
    o->check_firmware = true;
    o->out = e->out;
    o->err = e->err;
}

static void test_random_order(void **state)
{
    env_t e;
    hem_random_opts o;
    (void)state;

    env_open(&e, 0);
    random_opts(&o, &e, "0");
    assert_int_equal(hem_random_run(e.ctx, &o), HEM_RANDOM_USAGE);
    assert_int_equal((int)requests(&e), 0);
    env_close(&e);

    env_open(&e, 0);
    random_opts(&o, &e, "16");
    o.passphrase = NULL;                       /* no credential */
    assert_int_equal(hem_random_run(e.ctx, &o), HEM_RANDOM_USAGE);
    assert_int_equal((int)requests(&e), 0);
    env_close(&e);

    env_open(&e, 0);
    random_opts(&o, &e, "16");
    push(&e, 200, VERSION_122);
    assert_int_equal(hem_random_run(e.ctx, &o), HEM_TOOL_EXIT_FIRMWARE);
    assert_int_equal((int)requests(&e), 1);
    env_close(&e);
}

/* REQ-TOOL-010: --mobile is one push naming keymgmt:search. */
static void test_random_mobile_one_push(void **state)
{
    env_t e;
    hem_random_opts o;
    (void)state;

    env_open(&e, 1);
    random_opts(&o, &e, "4");
    o.passphrase = NULL;
    o.mobile = true;
    o.check_firmware = false;
    push_mobile_acquisition(&e);
    push(&e, 200, "{\"rnd\":\"AQIDBA==\"}");
    assert_int_equal(hem_random_run(e.ctx, &o), HEM_RANDOM_OK);
    assert_int_equal((int)pushes_naming(&e, "keymgmt:search"), 1);
    assert_string_equal(text_of(e.out), "01020304\n");
    env_close(&e);
}

/* --- keys gen / rm / update ------------------------------------------------ */

static void gen_opts(hem_keys_gen_opts *o, env_t *e)
{
    memset(o, 0, sizeof *o);
    o->passphrase = EJWT_FX_PASSPHRASE;
    o->type = "ED25519";
    o->label = "k";
    o->check_firmware = true;
    o->out = e->out;
    o->err = e->err;
}

static void test_keys_order(void **state)
{
    env_t e;
    hem_keys_gen_opts g;
    hem_keys_rm_opts r;
    hem_keys_update_opts u;
    (void)state;

    /* keys gen: a mode outside the six, an empty mode, no label, a descr
     * starting EXTAID - each exit 2 with zero calls. */
    env_open(&e, 0);
    gen_opts(&g, &e);
    g.mode = "HPKE,ECDH";
    assert_int_equal(hem_keys_gen_run(e.ctx, &g), HEM_KEYS_USAGE);
    g.mode = "";
    assert_int_equal(hem_keys_gen_run(e.ctx, &g), HEM_KEYS_USAGE);
    gen_opts(&g, &e);
    g.label = NULL;
    assert_int_equal(hem_keys_gen_run(e.ctx, &g), HEM_KEYS_USAGE);
    gen_opts(&g, &e);
    g.descr = "EXTAIDx";
    assert_int_equal(hem_keys_gen_run(e.ctx, &g), HEM_KEYS_USAGE);
    assert_int_equal((int)requests(&e), 0);

    /* keys rm without a selection, keys update without a field. */
    memset(&r, 0, sizeof r);
    r.passphrase = EJWT_FX_PASSPHRASE;
    r.check_firmware = true;
    r.out = e.out;
    r.err = e.err;
    assert_int_equal(hem_keys_rm_run(e.ctx, &r), HEM_KEYS_USAGE);
    memset(&u, 0, sizeof u);
    u.passphrase = EJWT_FX_PASSPHRASE;
    u.kid = KID;
    u.check_firmware = true;
    u.out = e.out;
    u.err = e.err;
    assert_int_equal(hem_keys_update_run(e.ctx, &u), HEM_KEYS_USAGE);
    assert_int_equal((int)requests(&e), 0);
    env_close(&e);

    /* Valid input on firmware 1.2.2: the version read only, exit 15. */
    env_open(&e, 0);
    gen_opts(&g, &e);
    push(&e, 200, VERSION_122);
    assert_int_equal(hem_keys_gen_run(e.ctx, &g), HEM_TOOL_EXIT_FIRMWARE);
    assert_int_equal((int)requests(&e), 1);
    env_close(&e);
}

/* REQ-TOOL-009: keys gen --mobile is one push naming keymgmt:gen. */
static void test_keys_gen_mobile_one_push(void **state)
{
    env_t e;
    hem_keys_gen_opts g;
    (void)state;

    env_open(&e, 1);
    gen_opts(&g, &e);
    g.passphrase = NULL;
    g.mobile = true;
    g.check_firmware = false;
    push_mobile_acquisition(&e);
    push(&e, 200, "{\"kid\":\"" NEW_KID "\",\"created\":1794823000,"
                  "\"type\":\"ED25519\",\"label\":\"k\","
                  "\"updated\":1794823000}");
    assert_int_equal(hem_keys_gen_run(e.ctx, &g), HEM_KEYS_OK);
    assert_int_equal((int)pushes_naming(&e, "keymgmt:gen"), 1);
    assert_non_null(strstr(text_of(e.out), NEW_KID));
    env_close(&e);
}

/* --- logs, sign ------------------------------------------------------------ */

static void test_logs_sign_order(void **state)
{
    env_t e;
    hem_logs_opts l;
    hem_sign_opts s;
    (void)state;

    env_open(&e, 0);
    memset(&l, 0, sizeof l);
    l.passphrase = EJWT_FX_PASSPHRASE;
    l.check_firmware = true;
    l.out = e.out;
    l.err = e.err;
    assert_int_equal(hem_logs_get_run(e.ctx, &l, "1234", NULL),
                     HEM_LOGS_USAGE);
    assert_int_equal(hem_logs_get_run(e.ctx, &l, "0000abcg", NULL),
                     HEM_LOGS_USAGE);
    l.challenge_hex = "zz";
    assert_int_equal(hem_logs_key_run(e.ctx, &l), HEM_LOGS_USAGE);
    l.challenge_hex = NULL;
    l.passphrase = NULL;                       /* no credential */
    assert_int_equal(hem_logs_list_run(e.ctx, &l), HEM_LOGS_USAGE);

    memset(&s, 0, sizeof s);
    s.passphrase = EJWT_FX_PASSPHRASE;
    s.kid = "not-a-kid";
    s.check_firmware = true;
    s.out = e.out;
    s.err = e.err;
    assert_int_equal(hem_sign_run(e.ctx, &s), HEM_SIGN_USAGE);
    assert_int_equal((int)requests(&e), 0);
    assert_non_null(strstr(text_of(e.err), "exactly 8 hex digits"));
    env_close(&e);
}

/* --- init-device, wipe-device ------------------------------------------------ */

static void init_opts(hem_init_opts *o, env_t *e)
{
    memset(o, 0, sizeof *o);
    o->passphrase = EJWT_FX_PASSPHRASE;
    o->master_hex = "00112233445566778899aabbccddeeff"
                    "00112233445566778899aabbccddeeff";
    o->user = "u";
    o->email = "e@x";
    o->hostname = "h.local";
    o->check_firmware = true;
    o->poll_delay_ms = 0;
    o->out = e->out;
    o->err = e->err;
}

static void test_init_wipe_order(void **state)
{
    env_t e;
    hem_init_opts i;
    hem_wipe_opts w;
    (void)state;

    env_open(&e, 0);
    init_opts(&i, &e);
    i.policy_list = "foo";
    assert_int_equal(hem_init_device_run(e.ctx, &i), HEM_INIT_USAGE);
    init_opts(&i, &e);
    i.storage_mode = 82;
    i.storage_mode_set = true;
    assert_int_equal(hem_init_device_run(e.ctx, &i), HEM_INIT_USAGE);
    init_opts(&i, &e);
    i.master_hex = NULL;
    assert_int_equal(hem_init_device_run(e.ctx, &i), HEM_INIT_USAGE);
    init_opts(&i, &e);
    i.master_hex = "00112233445566778899aabbccddeeff"
                   "00112233445566778899aabbccddeefX";   /* a typo at 63 */
    assert_int_equal(hem_init_device_run(e.ctx, &i), HEM_INIT_USAGE);
    init_opts(&i, &e);
    i.master_generate = 1;
    i.master_hex = NULL;
    i.policy_list = "none,pubkey_in_list";
    assert_int_equal(hem_init_device_run(e.ctx, &i), HEM_INIT_USAGE);

    memset(&w, 0, sizeof w);
    w.passphrase = EJWT_FX_PASSPHRASE;
    w.mobile = true;
    w.check_firmware = true;
    w.out = e.out;
    w.err = e.err;
    assert_int_equal(hem_wipe_device_run(e.ctx, &w), HEM_WIPE_USAGE);
    assert_int_equal((int)requests(&e), 0);
    assert_null(strstr(text_of(e.out), "MASTER MNEMONIC"));
    env_close(&e);

    /* A generated mnemonic is printed only for a supported firmware. */
    env_open(&e, 0);
    init_opts(&i, &e);
    i.master_hex = NULL;
    i.master_generate = 1;
    push(&e, 200, VERSION_122);
    assert_int_equal(hem_init_device_run(e.ctx, &i), HEM_TOOL_EXIT_FIRMWARE);
    assert_int_equal((int)requests(&e), 1);
    assert_null(strstr(text_of(e.out), "MASTER MNEMONIC"));
    env_close(&e);
}

/* --- ext login, config, kdf ------------------------------------------------ */

static void test_ext_config_kdf_order(void **state)
{
    env_t e;
    hem_ext_login_opts x;
    hem_config_opts c;
    hem_kdf_opts k;
    const char *bad[] = { "bogus scope!", "keymgmt:LIST",
                          "storage:disk0 storage:disk1",
                          "keymgmt:use:0011", "storage:disk2" };
    size_t n;
    (void)state;

    env_open(&e, 1);
    for (n = 0; n < sizeof bad / sizeof bad[0]; n++) {
        memset(&x, 0, sizeof x);
        x.scope = bad[n];
        x.check_firmware = true;
        x.out = e.out;
        x.err = e.err;
        assert_int_equal(hem_ext_login_run(e.ctx, &x), HEM_EXT_USAGE);
    }
    assert_null(strstr(text_of(e.out), "Push sent"));

    memset(&c, 0, sizeof c);
    c.check_firmware = true;
    c.out = e.out;
    c.err = e.err;
    assert_int_equal(hem_config_run(e.ctx, &c), HEM_CONFIG_USAGE);

    memset(&k, 0, sizeof k);
    k.kid = KID;
    k.check_firmware = true;
    k.out = e.out;
    k.err = e.err;
    assert_int_equal(hem_kdf_run(e.ctx, &k), HEM_KDF_USAGE);
    assert_int_equal((int)requests(&e), 0);
    env_close(&e);
}

/* REQ-TOOL-047: kdf --mobile is one confirmation for the key. */
static void test_kdf_mobile_one_push(void **state)
{
    env_t e;
    hem_kdf_opts k;
    (void)state;

    env_open(&e, 1);
    memset(&k, 0, sizeof k);
    k.kid = KID;
    k.mobile = true;
    k.out = e.out;
    k.err = e.err;
    push_mobile_acquisition(&e);
    push(&e, 200, "{\"okm\":\"" B64_32 "\"}");
    assert_int_equal(hem_kdf_run(e.ctx, &k), HEM_KDF_OK);
    assert_int_equal((int)pushes_naming(&e, "keymgmt:use:" KID), 1);
    assert_string_equal(text_of(e.out), B64_32 "\n");
    env_close(&e);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_gate),
        cmocka_unit_test(test_random_order),
        cmocka_unit_test(test_random_mobile_one_push),
        cmocka_unit_test(test_keys_order),
        cmocka_unit_test(test_keys_gen_mobile_one_push),
        cmocka_unit_test(test_logs_sign_order),
        cmocka_unit_test(test_init_wipe_order),
        cmocka_unit_test(test_ext_config_kdf_order),
        cmocka_unit_test(test_kdf_mobile_one_push),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}
