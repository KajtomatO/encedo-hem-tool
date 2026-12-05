/*
 * test_config_tool.c — hem-tool `config` (hem-tool-core config_cmd.c)
 * driven offline through the fake transport, with the firmware 1.3.x
 * replies of the SDK's tests/unit/test_config.c (CONFIG_FULL = the OAS
 * `ppa` example, CONFIG_EPA, the policy variants).
 *
 * verifies: REQ-TOOL-054 (every member of the full reply appears once, in
 *           its line; one acquisition for system:config and one GET
 *           /api/system/config; policy [] -> none, one name, all three in
 *           the device's order, absent -> "(not reported)"; an EPA reply
 *           prints no storage or secure-element line; the user-key change
 *           values spk / nonce never printed; 409 -> 16; 403 -> 1;
 *           --mobile one push for system:config; a 1.2.x firmware -> 15)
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
#include "config_cmd.h"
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
#define B64_32 "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
#define VERSION_122 "{\"hwv\":\"PPA rev 2.2\",\"fwv\":\"Encedo nGINE FW v1.2.2\"," \
                    "\"blv\":\"Encedo nGINE BL v1.1.0\"}"

/* SDK tests/unit/test_config.c (OAS 1.3.1 2078-2127). */
static const char CONFIG_FULL[] =
    "{\"iat\":1790000000,\"uts\":1792900000,"
    "\"instanceid\":\"378a463a-70a8-4d52-b199-b20cc4b8833c\","
    "\"eid\":\"2W/AbJwPedopPVrMvEXjxvAgZ2+goyuAly0mQF9ymDs=\","
    "\"eid_sign\":\"FgGbp8ddkg5JjxKlt36pUNHKKQQs6W8nU2mM1kVXc2M=\","
    "\"user\":\"John Doe\",\"email\":\"john@example.com\","
    "\"hostname\":\"my.ence.do\",\"dnsd\":true,\"trusted_ts\":false,"
    "\"trusted_backend\":true,\"allow_keysearch\":false,"
    "\"policy\":[\"raw_ecdh_enabled\"],\"origin\":\"*\",\"ctx\":0,"
    "\"ip\":\"192.168.7.1/24\",\"http_option_hsts\":false,"
    "\"http_option_dosprot_mode\":0,\"genuine_id\":\"0123a5f61c9e2d4bee\","
    "\"storage_mode\":163,\"storage_disk0size\":1000000,"
    "\"storage_capacity\":15622140,"
    "\"spk\":\"6d7ldUTY1tXhp4q131PcUY67rTND1cpUF4uUX1TYKgQ=\","
    "\"nonce\":\"oTb3agYAepgb5YB227tu+g1E50fjhIP6NU6NIbIW4u0=\"}";
static const char CONFIG_EPA[] =
    "{\"iat\":1790000000,\"uts\":1792900000,"
    "\"instanceid\":\"9c1f5e2a-0b7d-4c3e-8f21-5a6b7c8d9e0f\","
    "\"eid\":\"2W/AbJwPedopPVrMvEXjxvAgZ2+goyuAly0mQF9ymDs=\","
    "\"eid_sign\":\"FgGbp8ddkg5JjxKlt36pUNHKKQQs6W8nU2mM1kVXc2M=\","
    "\"user\":\"hsm-operator\",\"email\":\"ops@example.com\","
    "\"hostname\":\"epa117.cloud.ence.do\",\"dnsd\":false,\"trusted_ts\":true,"
    "\"trusted_backend\":true,\"allow_keysearch\":true,\"policy\":[],"
    "\"origin\":\"*\",\"ctx\":0,\"ip\":\"192.168.103.1/24\","
    "\"http_option_hsts\":true,\"http_option_dosprot_mode\":2,"
    "\"spk\":\"6d7ldUTY1tXhp4q131PcUY67rTND1cpUF4uUX1TYKgQ=\","
    "\"nonce\":\"oTb3agYAepgb5YB227tu+g1E50fjhIP6NU6NIbIW4u0=\"}";

static int64_t g_now;
static int64_t test_now_fn(void) { return g_now; }

static char *slurp(FILE *f)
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
    return b;
}

typedef struct {
    ehem_transport *fake;
    ehem_ctx       *ctx;
    FILE           *out, *err;
    char           *out_text, *err_text;
    int             ret;
} env_t;

static void push(env_t *e, long status, const char *body)
{
    assert_int_equal(fake_transport_push_response(e->fake, EHEM_OK, status,
                                                  body), 0);
}

static void push_login(env_t *e)
{
    char payload[96], seg[160], resp[768];
    int m;
    size_t sn;
    push(e, 200, CHALLENGE_JSON);
    m = snprintf(payload, sizeof payload, "{\"exp\":%lld,\"k\":\"st\"}",
                 (long long)(EJWT_FX_NOW + 100000));
    sn = ehem_b64url_encode((const uint8_t *)payload, (size_t)m, seg,
                            sizeof seg);
    assert_int_not_equal(sn, (size_t)-1);
    snprintf(resp, sizeof resp, "{\"token\":\"hdr.%s.sig\"}", seg);
    push(e, 200, resp);
}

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

/* modes: 0 passphrase, 1 mobile, 2 passphrase + the firmware check with a
 * 1.2.2 version reply. */
static void run(env_t *e, int mode, long status, const char *reply)
{
    ehem_options opts;
    hem_config_opts o;

    memset(e, 0, sizeof *e);
    g_now = EJWT_FX_NOW;
    ehem_auth_test_set_clock(test_now_fn);
    ehem_auth_test_set_kdf_iters(1000);
    e->fake = fake_transport_new();
    assert_non_null(e->fake);
    ehem_options_init(&opts);
    opts.transport = e->fake;
    if (mode == 1) {
        opts.confirm_timeout_ms = 2000;
    }
    assert_int_equal(ehem_ctx_create("https://hem.local", &opts, &e->ctx),
                     EHEM_OK);
    e->out = tmpfile();
    e->err = tmpfile();
    assert_non_null(e->out);
    assert_non_null(e->err);
    memset(&o, 0, sizeof o);
    o.out = e->out;
    o.err = e->err;
    if (mode == 2) {
        o.check_firmware = true;
        push(e, 200, VERSION_122);
    }
    if (mode == 1) {
        o.mobile = true;
        push_mobile_acquisition(e);
    } else {
        o.passphrase = EJWT_FX_PASSPHRASE;
        push_login(e);
    }
    push(e, status, reply);
    e->ret = hem_config_run(e->ctx, &o);
    e->out_text = slurp(e->out);
    e->err_text = slurp(e->err);
}

static void done(env_t *e)
{
    free(e->out_text);
    free(e->err_text);
    fclose(e->out);
    fclose(e->err);
    ehem_ctx_destroy(e->ctx);
    fake_transport_free(e->fake);
}

/* `line` appears exactly once in `text`. */
static void assert_once(const char *text, const char *line)
{
    const char *p = strstr(text, line);
    assert_non_null(p);
    assert_null(strstr(p + 1, line));
}

static void test_config_full(void **state)
{
    env_t e;
    char claim[64];
    const fake_captured_request *r;
    (void)state;

    run(&e, 0, 200, CONFIG_FULL);
    assert_int_equal(e.ret, HEM_CONFIG_OK);
    assert_once(e.out_text, "hostname: my.ence.do\n");
    assert_once(e.out_text, "user: John Doe\n");
    assert_once(e.out_text, "email: john@example.com\n");
    assert_once(e.out_text, "instanceid: 378a463a-70a8-4d52-b199-"
                            "b20cc4b8833c\n");
    assert_once(e.out_text, "initialised: 2026-09-21 14:13:20Z\n");
    assert_once(e.out_text, "last update: 2026-10-25 03:46:40Z\n");
    assert_once(e.out_text, "eid: 2W/AbJwPedopPVrMvEXjxvAgZ2+goyuAly0mQF9ymDs=\n");
    assert_once(e.out_text, "eid_sign: FgGbp8ddkg5JjxKlt36pUNHKKQQs6W8nU2mM1"
                            "kVXc2M=\n");
    assert_once(e.out_text, "secure element: 0123a5f61c9e2d4bee\n");
    assert_once(e.out_text, "policy: raw_ecdh_enabled (set at "
                            "initialisation; only a wipe changes it)\n");
    assert_once(e.out_text, "trusted time: no\n");
    assert_once(e.out_text, "trusted backend: yes\n");
    assert_once(e.out_text, "allow keysearch: no\n");
    assert_once(e.out_text, "dnsd: yes\n");
    assert_once(e.out_text, "hsts: no\n");
    assert_once(e.out_text, "dos protection: off\n");
    assert_once(e.out_text, "ip: 192.168.7.1/24\n");
    assert_once(e.out_text, "origin: *\n");
    assert_once(e.out_text, "ctx: 0\n");
    assert_once(e.out_text, "storage mode: 163\n");
    assert_once(e.out_text, "disk0 size: 1000000 sectors\n");
    assert_once(e.out_text, "capacity: 15622140 sectors\n");
    /* the user-key change values are never shown */
    assert_null(strstr(e.out_text, "6d7ldUTY1t"));
    assert_null(strstr(e.out_text, "oTb3agYAep"));
    assert_null(strstr(e.out_text, "spk"));
    assert_null(strstr(e.out_text, "nonce"));
    /* one acquisition, one GET */
    assert_int_equal((int)fake_transport_request_count(e.fake), 3);
    assert_int_equal((int)count_token_posts(e.fake), 1);
    scope_claim_of(e.fake, 1, claim, sizeof claim);
    assert_string_equal(claim, "\"system:config\"");
    r = fake_transport_request(e.fake, 2);
    assert_string_equal(r->path, "/api/system/config");
    assert_int_equal(r->method, EHEM_HTTP_GET);
    done(&e);
}

static void test_config_policy_variants(void **state)
{
    static const struct { const char *reply, *line; } v[] = {
        { "{\"hostname\":\"H\",\"user\":\"U\",\"policy\":[]}",
          "policy: none (set at initialisation" },
        { "{\"hostname\":\"H\",\"user\":\"U\",\"policy\":[\"pubkey_in_list\"]}",
          "policy: pubkey_in_list (set at initialisation" },
        { "{\"hostname\":\"H\",\"user\":\"U\",\"policy\":[\"pubkey_in_list\","
          "\"raw_ecdh_enabled\",\"pubkey_in_search\"]}",
          "policy: raw_ecdh_enabled,pubkey_in_search,pubkey_in_list (set" },
        { "{\"hostname\":\"H\",\"user\":\"U\"}", "policy: (not reported)\n" },
    };
    size_t i;
    (void)state;

    for (i = 0; i < sizeof v / sizeof v[0]; i++) {
        env_t e;
        run(&e, 0, 200, v[i].reply);
        assert_int_equal(e.ret, HEM_CONFIG_OK);
        assert_non_null(strstr(e.out_text, v[i].line));
        done(&e);
    }

    /* A minimal reply: only the members sent. */
    {
        env_t e;
        run(&e, 0, 200, "{\"hostname\":\"H\",\"user\":\"U\"}");
        assert_string_equal(e.out_text, "hostname: H\nuser: U\n"
                                        "policy: (not reported)\n");
        done(&e);
    }
}

static void test_config_epa(void **state)
{
    env_t e;
    (void)state;

    run(&e, 0, 200, CONFIG_EPA);
    assert_int_equal(e.ret, HEM_CONFIG_OK);
    assert_non_null(strstr(e.out_text, "hostname: epa117.cloud.ence.do\n"));
    assert_non_null(strstr(e.out_text, "policy: none (set"));
    assert_non_null(strstr(e.out_text, "dos protection: 2 s\n"));
    assert_non_null(strstr(e.out_text, "hsts: yes\n"));
    assert_null(strstr(e.out_text, "storage mode"));
    assert_null(strstr(e.out_text, "disk0 size"));
    assert_null(strstr(e.out_text, "capacity"));
    assert_null(strstr(e.out_text, "secure element"));
    done(&e);
}

static void test_config_statuses_mobile_firmware(void **state)
{
    env_t e;
    size_t i, pushes = 0, total;
    (void)state;

    run(&e, 0, 409, NULL);
    assert_int_equal(e.ret, HEM_TOOL_EXIT_STATE);
    assert_string_equal(e.out_text, "");
    assert_non_null(strstr(e.err_text, "hem-tool status"));
    done(&e);

    run(&e, 0, 403, NULL);
    assert_int_equal(e.ret, HEM_CONFIG_RUNTIME);
    done(&e);

    run(&e, 0, 200, "{\"hostname\":\"H\"}");      /* no user: protocol */
    assert_int_equal(e.ret, HEM_CONFIG_RUNTIME);
    done(&e);

    run(&e, 1, 200, CONFIG_FULL);
    assert_int_equal(e.ret, HEM_CONFIG_OK);
    total = fake_transport_request_count(e.fake);
    for (i = 0; i < total; i++) {
        const fake_captured_request *r = fake_transport_request(e.fake, i);
        if (strcmp(r->path, "/api/auth/ext/request") == 0) {
            pushes++;
            assert_non_null(strstr((const char *)r->body, "system:config"));
        }
    }
    assert_int_equal((int)pushes, 1);
    done(&e);

    run(&e, 2, 200, CONFIG_FULL);
    assert_int_equal(e.ret, HEM_TOOL_EXIT_FIRMWARE);
    assert_int_equal((int)fake_transport_request_count(e.fake), 1);
    assert_string_equal(e.out_text, "");
    done(&e);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_config_full),
        cmocka_unit_test(test_config_policy_variants),
        cmocka_unit_test(test_config_epa),
        cmocka_unit_test(test_config_statuses_mobile_firmware),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}
