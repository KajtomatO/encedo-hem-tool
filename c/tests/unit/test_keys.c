/*
 * test_keys.c — hem-tool `keys` support: the protected-key classifier, `keys
 * list`, and `keys rm`, driven offline through the fake transport.
 *
 * verifies: REQ-TOOL-004 (keys list: full-repo walk prints every key once with
 *           [PROTECTED] marks + summary; read-only; missing passphrase → exit 2;
 *           auth failure → exit 1), REQ-TOOL-005 (rev 3: a system record
 *           by its GENERIC_DER / CERT / DER-PKEY type, a pairing by its
 *           EXTAID descr whatever its label, the legacy labels: exact TLS
 *           labels, near-misses unprotected, (Android)/(iPhone) any case /
 *           position), REQ-TOOL-036 (keys list --pubkey), REQ-TOOL-033
 *           (keys rm: ONE login for keymgmt:list + keymgmt:del),
 *           REQ-TOOL-006 (keys rm:
 *           partition, --all vs --label-prefix, protected exact/partial guard,
 *           per-key literal-YES prompt, --yes bulk-only, dry-run, exit codes).
 *
 * The tool code under test (src/tools/hem-tool/keys.c via hem-tool-core) uses
 * ONLY the public API; the auth exchange is driven with the internal clock/KDF
 * seams (proto_auth.h) like test_cert_install. Output is captured via a portable
 * tmpfile() (not open_memstream — the M2-070 MinGW lesson).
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
#include "scope_claim.h"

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
    m = snprintf(payload, sizeof payload, "{\"exp\":%lld,\"k\":\"kl\"}",
                 (long long)(EJWT_FX_NOW + 100000));
    sn = ehem_b64url_encode((const uint8_t *)payload, (size_t)m, seg, sizeof seg);
    assert_int_not_equal(sn, (size_t)-1);
    snprintf(resp, sizeof resp, "{\"token\":\"hdr.%s.sig\"}", seg);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, resp), 0);
}

/* -------------------------------------------------------------------------- */
/* classifier (REQ-TOOL-005)                                                  */
/* -------------------------------------------------------------------------- */

static void test_classifier_table(void **state)
{
    (void)state;
    struct { const char *label; bool protected; } cases[] = {
        /* exact TLS material → protected */
        { "TLS PrivateKey",       true },
        { "TLS Certificate",      true },
        /* near-misses → NOT protected */
        { "tls privatekey",       false },   /* case differs; exact match only */
        { "TLS PrivateKey 2",     false },   /* not exact */
        { "TLS Certificate ",     false },   /* trailing space */
        { "TLS",                  false },
        /* (Android)/(iPhone) substrings, any case/position → protected */
        { "SM-S938B (Android)",   true },
        { "(android) tail",       true },
        { "MID(ANDROID)DLE",      true },
        { "My (iPhone)",          true },
        { "(IPHONE)",             true },
        { "x(iPhOnE)y",           true },
        /* ordinary labels → NOT protected */
        { "it-ecdh-1",            false },
        { "Encedo OIDC - tomasz", false },
        { "android",              false },   /* no parens */
        { "iphone user",          false },   /* no parens */
        { "",                     false },
    };
    size_t i;
    for (i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        if (hem_key_is_protected(cases[i].label, "ED25519", NULL, 0) !=
            cases[i].protected) {
            fail_msg("classifier: '%s' expected %s",
                     cases[i].label, cases[i].protected ? "protected" : "unprotected");
        }
    }
    assert_false(hem_key_is_protected(NULL, NULL, NULL, 0));
}

/* verifies: REQ-TOOL-005 rev 3 - the type and descr rules: a system record
 * is protected whatever its label; a pairing record by its EXTAID descr
 * (a renamed phone stays protected); an ordinary key with a lookalike descr
 * is not. */
static void test_classifier_type_and_descr(void **state)
{
    static const uint8_t pairing[] = "EXTAID\x01\x02";
    static const uint8_t lookalike[] = "extaid-ish";
    static const uint8_t short_d[] = "EXTAI";
    ehem_key_entry e;
    (void)state;

    assert_true(hem_key_is_protected("renamed", "PKEY,GENERIC_DER", NULL, 0));
    assert_true(hem_key_is_protected("x", "ATT,PKEY,GENERIC_DER", NULL, 0));
    assert_true(hem_key_is_protected("x", "CERT,GENERIC_DER", NULL, 0));
    assert_true(hem_key_type_is_system("CERT,GENERIC_DER"));
    assert_false(hem_key_type_is_system("ECDH,ExDSA,SECP256R1"));
    assert_false(hem_key_type_is_system(NULL));

    assert_true(hem_key_is_protected("Pixel 9", "ECDH,CURVE25519", pairing,
                                     sizeof pairing - 1));
    assert_false(hem_key_is_protected("Pixel 9", "ECDH,CURVE25519", lookalike,
                                      sizeof lookalike - 1));
    assert_false(hem_key_descr_is_pairing(short_d, sizeof short_d - 1));
    assert_true(hem_key_descr_is_pairing((const uint8_t *)HEM_KEY_PAIRING_PREFIX,
                                         HEM_KEY_PAIRING_PREFIX_LEN));

    memset(&e, 0, sizeof e);
    e.label = (char *)"plain";
    e.type = (char *)"ECDH,CURVE25519";
    e.descr = (uint8_t *)pairing;
    e.descr_len = sizeof pairing - 1;
    assert_true(hem_key_entry_is_protected(&e));
    e.descr = NULL;
    e.descr_len = 0;
    assert_false(hem_key_entry_is_protected(&e));
    assert_false(hem_key_entry_is_protected(NULL));
}

/* -------------------------------------------------------------------------- */
/* keys list (REQ-TOOL-004)                                                   */
/* -------------------------------------------------------------------------- */

typedef struct { const char *kid; const char *label; const char *type; } kspec;

static void push_key_page(ehem_transport *fake, int total, int offset,
                          const kspec *ks, int n)
{
    /* The firmware 1.3.x list envelope (SDK test_keymgmt.c
     * test_list_envelope_counters): offset, deleted, invalid, total, listed,
     * then records with created/updated and the flag-set type. */
    char buf[4096];
    int off = snprintf(buf, sizeof buf,
                       "{\"offset\":%d,\"deleted\":0,\"invalid\":0,"
                       "\"total\":%d,\"listed\":%d,\"list\":[",
                       offset, total, n);
    int i;
    for (i = 0; i < n; i++) {
        off += snprintf(buf + off, sizeof buf - (size_t)off,
                        "%s{\"kid\":\"%s\",\"created\":1794823000,"
                        "\"updated\":1794823000,\"type\":\"%s\","
                        "\"label\":\"%s\"}",
                        i == 0 ? "" : ",", ks[i].kid, ks[i].type, ks[i].label);
    }
    snprintf(buf + off, sizeof buf - (size_t)off, "]}");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, buf), 0);
}

/* keys list --pubkey (REQ-TOOL-036): the /pubkey form of the walk; each
 * returned public key printed under its key; the summary counts them; when
 * the device returns none for keys that could carry one, the policy note.
 * verifies: REQ-TOOL-036 */
static void run_list_pubkey(const char *page, char *out, char *err, size_t cap,
                            ehem_transport **fake_out)
{
    ehem_transport *fake = fake_transport_new();
    FILE *o = tmpfile(), *e = tmpfile();
    hem_keys_opts ko;
    ehem_ctx *ctx;
    size_t n;

    set_now(EJWT_FX_NOW);
    push_login(fake);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, page), 0);
    ctx = ctx_with(fake);
    memset(&ko, 0, sizeof ko);
    ko.passphrase = EJWT_FX_PASSPHRASE;
    ko.pubkey = true;
    ko.out = o;
    ko.err = e;
    assert_int_equal(hem_keys_list_run(ctx, &ko), HEM_KEYS_OK);
    rewind(o);
    n = fread(out, 1, cap - 1, o);
    out[n] = '\0';
    rewind(e);
    n = fread(err, 1, cap - 1, e);
    err[n] = '\0';
    fclose(o);
    fclose(e);
    ehem_ctx_destroy(ctx);
    *fake_out = fake;
}

static void test_keys_list_pubkey(void **state)
{
    char out[2048], err[1024];
    ehem_transport *fake;
    (void)state;

    run_list_pubkey(
        "{\"offset\":0,\"deleted\":0,\"invalid\":1,\"total\":3,\"listed\":3,"
        "\"list\":["
        "{\"kid\":\"00000000000000000000000000000001\",\"created\":1,"
        "\"updated\":1,\"type\":\"ATT,PKEY,ExDSA,ED25519\",\"label\":\"ed\","
        "\"pubkey\":\"AQID\"},"
        "{\"kid\":\"00000000000000000000000000000002\",\"created\":1,"
        "\"updated\":1,\"type\":\"AES256\",\"label\":\"aes\"},"
        "{\"kid\":\"00000000000000000000000000000003\",\"created\":1,"
        "\"updated\":1,\"type\":\"CERT,GENERIC_DER\",\"label\":\"TLS Certificate\"}"
        "]}", out, err, sizeof out, &fake);
    assert_string_equal(fake_transport_request(fake, 2)->path,
                        "/api/keymgmt/list/0/10/pubkey");
    assert_non_null(strstr(out, "'ed'  (ATT,PKEY,ExDSA,ED25519)\n"
                                "      pubkey: AQID\n"));
    assert_non_null(strstr(out, "3 key(s), 1 protected, 1 with a public key"));
    assert_null(strstr(err, "pubkey_in_list policy is off"));
    assert_non_null(strstr(err, "skipped 1 unreadable key record"));
    fake_transport_free(fake);

    /* The policy is off: no public key for a key that could carry one. */
    run_list_pubkey(
        "{\"offset\":0,\"deleted\":0,\"invalid\":0,\"total\":1,\"listed\":1,"
        "\"list\":["
        "{\"kid\":\"00000000000000000000000000000001\",\"created\":1,"
        "\"updated\":1,\"type\":\"ATT,PKEY,ExDSA,ED25519\",\"label\":\"ed\"}"
        "]}", out, err, sizeof out, &fake);
    assert_null(strstr(out, "pubkey:"));
    assert_non_null(strstr(out, "1 key(s), 0 protected, 0 with a public key"));
    assert_non_null(strstr(err, "init-device --policy pubkey_in_list"));
    fake_transport_free(fake);
}

/* Count non-overlapping occurrences of `needle` in `hay`. */
static int count_substr(const char *hay, const char *needle)
{
    int c = 0;
    size_t nlen = strlen(needle);
    const char *p = hay;
    while ((p = strstr(p, needle)) != NULL) {
        c++;
        p += nlen;
    }
    return c;
}

static void test_keys_list_marks_and_counts(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    /* Page 1 of 2 (12 keys total, device caps at 15; the walk pages by 10):
     * three protected (both TLS labels + an Android phone), seven ordinary. */
    const kspec page1[] = {
        { "00000000000000000000000000000000", "TLS PrivateKey",  "PKEY,GENERIC_DER" },
        { "00000000000000000000000000000001", "TLS Certificate", "CERT,GENERIC_DER" },
        { "00000000000000000000000000000002", "Pixel 8 (Android)", "ECDH,CURVE25519" },
        { "00000000000000000000000000000003", "it-key-3",  "ATT,PKEY,ExDSA,ED25519" },
        { "00000000000000000000000000000004", "it-key-4",  "ATT,PKEY,ExDSA,ED25519" },
        { "00000000000000000000000000000005", "it-key-5",  "ATT,PKEY,ExDSA,ED25519" },
        { "00000000000000000000000000000006", "it-key-6",  "ATT,PKEY,ExDSA,ED25519" },
        { "00000000000000000000000000000007", "it-key-7",  "ATT,PKEY,ExDSA,ED25519" },
        { "00000000000000000000000000000008", "it-key-8",  "ATT,PKEY,ExDSA,ED25519" },
        { "00000000000000000000000000000009", "it-key-9",  "ATT,PKEY,ExDSA,ED25519" },
    };
    const kspec page2[] = {
        { "00000000000000000000000000000010", "it-key-10", "ATT,PKEY,ExDSA,ED25519" },
        { "00000000000000000000000000000011", "it-key-11", "ATT,PKEY,ExDSA,ED25519" },
    };

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake);                              /* req 0,1 */
    push_key_page(fake, 12, 0, page1, 10);         /* req 2 */
    push_key_page(fake, 12, 10, page2, 2);         /* req 3 */

    ehem_ctx *ctx = ctx_with(fake);
    FILE *out = tmpfile();
    FILE *errf = tmpfile();
    assert_non_null(out);
    assert_non_null(errf);

    hem_keys_opts ko;
    memset(&ko, 0, sizeof ko);
    ko.passphrase = EJWT_FX_PASSPHRASE;
    ko.out = out;
    ko.err = errf;

    assert_int_equal(hem_keys_list_run(ctx, &ko), HEM_KEYS_OK);

    /* Read the captured listing back. */
    char content[4096];
    rewind(out);
    size_t n = fread(content, 1, sizeof content - 1, out);
    content[n] = '\0';

    /* Every key printed once (12 kids), exactly the 3 protected marks, summary.
     * Each key line starts "  <kid>"; all kids share a 28-zero prefix. */
    assert_int_equal(count_substr(content, "  0000000000000000000000000000"), 12);
    assert_int_equal(count_substr(content, "[PROTECTED]"), 3);
    assert_non_null(strstr(content, "'TLS PrivateKey'"));
    assert_non_null(strstr(content, "'Pixel 8 (Android)'"));
    assert_non_null(strstr(content, "12 key(s), 3 protected"));
    /* An ordinary key is present and its line is unmarked: the only 3 marks are
     * the protected ones (asserted above), so it-key-9 carries none. */
    assert_non_null(strstr(content, "'it-key-9'"));

    /* Read-only: login (2) + two list pages (2) — nothing else. */
    assert_int_equal((int)fake_transport_request_count(fake), 4);

    fclose(out);
    fclose(errf);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* No passphrase → HEM_KEYS_USAGE (2), and NO network traffic. */
static void test_keys_list_no_passphrase(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    ehem_ctx *ctx = ctx_with(fake);
    FILE *errf = tmpfile();
    assert_non_null(errf);

    hem_keys_opts ko;
    memset(&ko, 0, sizeof ko);
    ko.passphrase = NULL;
    ko.out = errf;   /* unused */
    ko.err = errf;

    assert_int_equal(hem_keys_list_run(ctx, &ko), HEM_KEYS_USAGE);
    assert_int_equal((int)fake_transport_request_count(fake), 0);

    fclose(errf);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* Auth failure (token POST rejected 401) → HEM_KEYS_RUNTIME (1). */
static void test_keys_list_auth_failure(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    /* challenge OK, then the token POST is rejected. */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  CHALLENGE_JSON), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 401, NULL), 0);

    ehem_ctx *ctx = ctx_with(fake);
    FILE *errf = tmpfile();
    assert_non_null(errf);

    hem_keys_opts ko;
    memset(&ko, 0, sizeof ko);
    ko.passphrase = EJWT_FX_PASSPHRASE;
    ko.out = errf;
    ko.err = errf;

    assert_int_equal(hem_keys_list_run(ctx, &ko), HEM_KEYS_RUNTIME);

    fclose(errf);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* -------------------------------------------------------------------------- */
/* keys rm (REQ-TOOL-006)                                                      */
/* -------------------------------------------------------------------------- */

#define KID_TLS_PRIV "10000000000000000000000000000001"
#define KID_TLS_CERT "10000000000000000000000000000002"
#define KID_REG_A    "20000000000000000000000000000001"
#define KID_REG_B    "20000000000000000000000000000002"

/* A repo with the two protected TLS keys and two ordinary keys. */
static const kspec REPO4[] = {
    { KID_TLS_PRIV, "TLS PrivateKey",  "PKEY,GENERIC_DER" },
    { KID_TLS_CERT, "TLS Certificate", "CERT,GENERIC_DER" },
    { KID_REG_A,    "it-a",            "ATT,PKEY,ExDSA,ED25519" },
    { KID_REG_B,    "it-b",            "ATT,PKEY,ExDSA,ED25519" },
};

static void push_delete_ok(ehem_transport *fake)
{
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, NULL), 0);
}

static int count_deletes(ehem_transport *fake)
{
    size_t i, n = fake_transport_request_count(fake);
    int c = 0;
    for (i = 0; i < n; i++) {
        if (fake_transport_request(fake, i)->method == EHEM_HTTP_DELETE) {
            c++;
        }
    }
    return c;
}

static bool was_deleted(ehem_transport *fake, const char *kid)
{
    char path[80];
    size_t i, n = fake_transport_request_count(fake);
    snprintf(path, sizeof path, "/api/keymgmt/delete/%s", kid);
    for (i = 0; i < n; i++) {
        const fake_captured_request *r = fake_transport_request(fake, i);
        if (r->method == EHEM_HTTP_DELETE && strcmp(r->path, path) == 0) {
            return true;
        }
    }
    return false;
}

/* A tmpfile pre-filled with `content` and rewound (scripted stdin). */
static FILE *scripted(const char *content)
{
    FILE *f = tmpfile();
    assert_non_null(f);
    if (content != NULL && content[0] != '\0') {
        fwrite(content, 1, strlen(content), f);
    }
    rewind(f);
    return f;
}

static void slurp(FILE *f, char *buf, size_t cap)
{
    size_t n;
    rewind(f);
    n = fread(buf, 1, cap - 1, f);
    buf[n] = '\0';
}

/* Common rm setup: a fake, an out+err tmpfile, an in tmpfile from `stdin_s`. */
typedef struct {
    ehem_transport *fake;
    ehem_ctx       *ctx;
    FILE           *out, *errf, *in;
} rm_fix;

static rm_fix rm_begin(const char *stdin_s)
{
    rm_fix f;
    f.fake = fake_transport_new();
    assert_non_null(f.fake);
    f.out = tmpfile();
    f.errf = tmpfile();
    f.in = scripted(stdin_s);
    assert_non_null(f.out);
    assert_non_null(f.errf);
    return f;
}

static void rm_fill_opts(hem_keys_rm_opts *ko, rm_fix *f)
{
    memset(ko, 0, sizeof *ko);
    ko->passphrase = EJWT_FX_PASSPHRASE;
    ko->out = f->out;
    ko->err = f->errf;
    ko->in  = f->in;
}

static void rm_end(rm_fix *f)
{
    fclose(f->out);
    fclose(f->errf);
    fclose(f->in);
    ehem_ctx_destroy(f->ctx);
    fake_transport_free(f->fake);
}

/* --all --yes: deletes exactly the two non-protected keys; the TLS pair is
 * neither deleted nor prompted for. */
static void test_rm_all_deletes_nonprotected(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    rm_fix f = rm_begin("");
    push_login(f.fake);                        /* list + del: ONE login */
    push_key_page(f.fake, 4, 0, REPO4, 4);
    push_delete_ok(f.fake);
    push_delete_ok(f.fake);
    f.ctx = ctx_with(f.fake);

    hem_keys_rm_opts ko;
    rm_fill_opts(&ko, &f);
    ko.all = 1;
    ko.assume_yes = 1;

    assert_int_equal(hem_keys_rm_run(f.ctx, &ko), HEM_KEYS_OK);
    /* verifies: REQ-TOOL-033 - one login carries both scopes */
    {
        char claim[2048];
        assert_int_equal(count_token_posts(f.fake), 1);
        scope_claim_of(f.fake, 1, claim, sizeof claim);
        assert_string_equal(claim, "[\"keymgmt:list\",\"keymgmt:del\"]");
        slurp(f.out, claim, sizeof claim);
        assert_non_null(strstr(claim, "hem-tool defrag"));
    }
    assert_int_equal(count_deletes(f.fake), 2);
    assert_true(was_deleted(f.fake, KID_REG_A));
    assert_true(was_deleted(f.fake, KID_REG_B));
    assert_false(was_deleted(f.fake, KID_TLS_PRIV));
    assert_false(was_deleted(f.fake, KID_TLS_CERT));

    rm_end(&f);
}

/* REQ-TOOL-005 rev 3: the classifier decides by label, type AND descr. A
 * repository whose protected records carry ORDINARY labels - an attestation
 * key (ATT,PKEY,GENERIC_DER), a certificate record (CERT,GENERIC_DER) and a
 * renamed phone pairing (descr "EXTAID...") - plus two user keys:
 * `keys list` marks three [PROTECTED] and `keys rm --all --yes` deletes the
 * two user keys only. verifies: REQ-TOOL-005 */
#define KID_ATT  "30000000000000000000000000000001"
#define KID_CERT "30000000000000000000000000000002"
#define KID_PAIR "30000000000000000000000000000003"
#define TYPE_DESCR_PAGE \
    "{\"offset\":0,\"deleted\":0,\"invalid\":0,\"total\":5,\"listed\":5," \
    "\"list\":[" \
    "{\"kid\":\"" KID_ATT "\",\"created\":1794823000,\"updated\":1794823000," \
    "\"type\":\"ATT,PKEY,GENERIC_DER\",\"label\":\"att\"}," \
    "{\"kid\":\"" KID_CERT "\",\"created\":1794823000,\"updated\":1794823000," \
    "\"type\":\"CERT,GENERIC_DER\",\"label\":\"web cert\"}," \
    "{\"kid\":\"" KID_PAIR "\",\"created\":1794823000,\"updated\":1794823000," \
    "\"type\":\"ECDH,CURVE25519\",\"label\":\"my phone\"," \
    "\"descr\":\"RVhUQUlEAQI=\"}," \
    "{\"kid\":\"" KID_REG_A "\",\"created\":1794823000,\"updated\":1794823000," \
    "\"type\":\"ATT,PKEY,ExDSA,ED25519\",\"label\":\"it-a\"}," \
    "{\"kid\":\"" KID_REG_B "\",\"created\":1794823000,\"updated\":1794823000," \
    "\"type\":\"ATT,PKEY,ExDSA,ED25519\",\"label\":\"it-b\"}]}"

static void test_rm_all_type_and_descr_protection(void **state)
{
    char buf[4096];
    (void)state;
    set_now(EJWT_FX_NOW);

    /* keys list: three marks, no label among them protected by name. */
    {
        rm_fix f = rm_begin("");
        hem_keys_opts lo;
        push_login(f.fake);
        assert_int_equal(fake_transport_push_response(f.fake, EHEM_OK, 200,
                                                      TYPE_DESCR_PAGE), 0);
        f.ctx = ctx_with(f.fake);
        memset(&lo, 0, sizeof lo);
        lo.passphrase = EJWT_FX_PASSPHRASE;
        lo.out = f.out;
        lo.err = f.errf;
        assert_int_equal(hem_keys_list_run(f.ctx, &lo), HEM_KEYS_OK);
        slurp(f.out, buf, sizeof buf);
        assert_int_equal(count_substr(buf, "[PROTECTED]"), 3);
        assert_non_null(strstr(buf, "5 key(s), 3 protected"));
        rm_end(&f);
    }

    /* keys rm --all --yes: exactly two DELETEs, of the user keys. */
    {
        rm_fix f = rm_begin("");
        hem_keys_rm_opts ko;
        push_login(f.fake);
        assert_int_equal(fake_transport_push_response(f.fake, EHEM_OK, 200,
                                                      TYPE_DESCR_PAGE), 0);
        push_delete_ok(f.fake);
        push_delete_ok(f.fake);
        f.ctx = ctx_with(f.fake);
        rm_fill_opts(&ko, &f);
        ko.all = 1;
        ko.assume_yes = 1;
        assert_int_equal(hem_keys_rm_run(f.ctx, &ko), HEM_KEYS_OK);
        assert_int_equal(count_deletes(f.fake), 2);
        assert_true(was_deleted(f.fake, KID_REG_A));
        assert_true(was_deleted(f.fake, KID_REG_B));
        assert_false(was_deleted(f.fake, KID_ATT));
        assert_false(was_deleted(f.fake, KID_CERT));
        assert_false(was_deleted(f.fake, KID_PAIR));
        rm_end(&f);
    }
}

/* --all --dry-run: reports, deletes nothing, exit 0. */
static void test_rm_dry_run(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    rm_fix f = rm_begin("");
    push_login(f.fake);
    push_key_page(f.fake, 4, 0, REPO4, 4);
    f.ctx = ctx_with(f.fake);

    hem_keys_rm_opts ko;
    rm_fill_opts(&ko, &f);
    ko.all = 1;
    ko.dry_run = 1;

    assert_int_equal(hem_keys_rm_run(f.ctx, &ko), HEM_KEYS_OK);
    assert_int_equal(count_deletes(f.fake), 0);

    char buf[2048];
    slurp(f.out, buf, sizeof buf);
    assert_non_null(strstr(buf, "dry-run: no keys deleted"));
    assert_non_null(strstr(buf, "regular targets:   2"));

    rm_end(&f);
}

/* No selection → exit 2 with no network I/O. */
static void test_rm_no_selection(void **state)
{
    (void)state;
    rm_fix f = rm_begin("");
    f.ctx = ctx_with(f.fake);

    hem_keys_rm_opts ko;
    rm_fill_opts(&ko, &f);
    /* neither all nor prefixes */

    assert_int_equal(hem_keys_rm_run(f.ctx, &ko), HEM_KEYS_USAGE);
    assert_int_equal((int)fake_transport_request_count(f.fake), 0);

    rm_end(&f);
}

/* --all together with --label-prefix → exit 2, no I/O. */
static void test_rm_mutually_exclusive(void **state)
{
    (void)state;
    rm_fix f = rm_begin("");
    f.ctx = ctx_with(f.fake);

    const char *prefixes[] = { "it-" };
    hem_keys_rm_opts ko;
    rm_fill_opts(&ko, &f);
    ko.all = 1;
    ko.prefixes = prefixes;
    ko.prefix_count = 1;

    assert_int_equal(hem_keys_rm_run(f.ctx, &ko), HEM_KEYS_USAGE);
    assert_int_equal((int)fake_transport_request_count(f.fake), 0);

    rm_end(&f);
}

/* No passphrase → exit 2, no I/O. */
static void test_rm_no_passphrase(void **state)
{
    (void)state;
    rm_fix f = rm_begin("");
    f.ctx = ctx_with(f.fake);

    hem_keys_rm_opts ko;
    rm_fill_opts(&ko, &f);
    ko.all = 1;
    ko.passphrase = NULL;

    assert_int_equal(hem_keys_rm_run(f.ctx, &ko), HEM_KEYS_USAGE);
    assert_int_equal((int)fake_transport_request_count(f.fake), 0);

    rm_end(&f);
}

/* --label-prefix that PARTIALLY matches a protected label → warn + skip it;
 * a non-protected key with the same prefix is still deleted. */
static void test_rm_prefix_partial_protected_skipped(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    static const kspec repo[] = {
        { KID_TLS_PRIV, "TLS PrivateKey", "PKEY,GENERIC_DER" },  /* protected */
        { KID_REG_A,    "TLS-mykey",      "ATT,PKEY,ExDSA,ED25519" },           /* regular, same prefix */
    };
    rm_fix f = rm_begin("");
    push_login(f.fake);
    push_key_page(f.fake, 2, 0, repo, 2);
    push_delete_ok(f.fake);                    /* only the regular one */
    f.ctx = ctx_with(f.fake);

    const char *prefixes[] = { "TLS" };
    hem_keys_rm_opts ko;
    rm_fill_opts(&ko, &f);
    ko.prefixes = prefixes;
    ko.prefix_count = 1;
    ko.assume_yes = 1;

    assert_int_equal(hem_keys_rm_run(f.ctx, &ko), HEM_KEYS_OK);
    assert_true(was_deleted(f.fake, KID_REG_A));
    assert_false(was_deleted(f.fake, KID_TLS_PRIV));
    assert_int_equal(count_deletes(f.fake), 1);

    char buf[2048];
    slurp(f.out, buf, sizeof buf);
    assert_non_null(strstr(buf, "protected skipped: 1"));
    assert_non_null(strstr(buf, "WARNING"));

    rm_end(&f);
}

/* --label-prefix EXACT match on a protected key: prompts; only literal "YES"
 * proceeds. Here the answer is "YES" → the protected key is deleted. */
static void test_rm_protected_exact_yes_deletes(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    static const kspec repo[] = {
        { KID_TLS_PRIV, "TLS PrivateKey", "PKEY,GENERIC_DER" },
    };
    rm_fix f = rm_begin("YES\n");
    push_login(f.fake);
    push_key_page(f.fake, 1, 0, repo, 1);
    push_delete_ok(f.fake);
    f.ctx = ctx_with(f.fake);

    const char *prefixes[] = { "TLS PrivateKey" };   /* exact label */
    hem_keys_rm_opts ko;
    rm_fill_opts(&ko, &f);
    ko.prefixes = prefixes;
    ko.prefix_count = 1;
    ko.assume_yes = 1;                         /* ignored for protected */

    assert_int_equal(hem_keys_rm_run(f.ctx, &ko), HEM_KEYS_OK);
    assert_true(was_deleted(f.fake, KID_TLS_PRIV));

    char buf[2048];
    slurp(f.out, buf, sizeof buf);
    assert_non_null(strstr(buf, "ABOUT TO DELETE PROTECTED DEVICE KEY"));

    rm_end(&f);
}

/* Protected exact match but a non-"YES" answer (here "yes") → skipped, no
 * delete, exit 0. Proves --yes does NOT auto-confirm protected keys. */
static void test_rm_protected_exact_declined(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    static const kspec repo[] = {
        { KID_TLS_PRIV, "TLS PrivateKey", "PKEY,GENERIC_DER" },
    };
    rm_fix f = rm_begin("yes\n");              /* lowercase — must NOT proceed */
    push_login(f.fake);
    push_key_page(f.fake, 1, 0, repo, 1);
    f.ctx = ctx_with(f.fake);

    const char *prefixes[] = { "TLS PrivateKey" };
    hem_keys_rm_opts ko;
    rm_fill_opts(&ko, &f);
    ko.prefixes = prefixes;
    ko.prefix_count = 1;
    ko.assume_yes = 1;

    assert_int_equal(hem_keys_rm_run(f.ctx, &ko), HEM_KEYS_OK);
    assert_int_equal(count_deletes(f.fake), 0);

    char buf[2048];
    slurp(f.out, buf, sizeof buf);
    assert_non_null(strstr(buf, "skipped " KID_TLS_PRIV));

    rm_end(&f);
}

/* --yes skips the BULK prompt (regular deleted with no stdin), but a protected
 * key still prompts: stdin "n" declines it. */
static void test_rm_yes_skips_bulk_not_protected(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    static const kspec repo[] = {
        { KID_REG_A,    "it-reg",         "ATT,PKEY,ExDSA,ED25519" },
        { KID_TLS_PRIV, "TLS PrivateKey", "PKEY,GENERIC_DER" },
    };
    rm_fix f = rm_begin("n\n");                /* answers the protected prompt */
    push_login(f.fake);
    push_key_page(f.fake, 2, 0, repo, 2);
    push_delete_ok(f.fake);                    /* it-reg */
    f.ctx = ctx_with(f.fake);

    const char *prefixes[] = { "it-reg", "TLS PrivateKey" };
    hem_keys_rm_opts ko;
    rm_fill_opts(&ko, &f);
    ko.prefixes = prefixes;
    ko.prefix_count = 2;
    ko.assume_yes = 1;

    assert_int_equal(hem_keys_rm_run(f.ctx, &ko), HEM_KEYS_OK);
    assert_true(was_deleted(f.fake, KID_REG_A));       /* bulk auto-approved */
    assert_false(was_deleted(f.fake, KID_TLS_PRIV));   /* protected declined */
    assert_int_equal(count_deletes(f.fake), 1);

    char buf[2048];
    slurp(f.out, buf, sizeof buf);
    assert_non_null(strstr(buf, "ABOUT TO DELETE PROTECTED"));

    rm_end(&f);
}

/* One failing delete among several → the rest still processed, exit 1. */
static void test_rm_delete_failure_continues(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    rm_fix f = rm_begin("");
    push_login(f.fake);
    push_key_page(f.fake, 4, 0, REPO4, 4);     /* regulars: it-a, it-b */
    assert_int_equal(fake_transport_push_response(f.fake, EHEM_OK, 406,
        NULL), 0);                             /* it-a delete FAILS (1.3.x: a
                                                * storage failure, empty body) */
    push_delete_ok(f.fake);                    /* it-b delete OK */
    f.ctx = ctx_with(f.fake);

    hem_keys_rm_opts ko;
    rm_fill_opts(&ko, &f);
    ko.all = 1;
    ko.assume_yes = 1;

    assert_int_equal(hem_keys_rm_run(f.ctx, &ko), HEM_KEYS_RUNTIME);
    assert_int_equal(count_deletes(f.fake), 2);          /* both attempted */
    assert_true(was_deleted(f.fake, KID_REG_B));

    char buf[2048];
    slurp(f.out, buf, sizeof buf);
    assert_non_null(strstr(buf, "done: 1 deleted, 1 failed"));

    rm_end(&f);
}

/* Firmware 1.3.x delete refusals: 404 (the key went away since the
 * listing → EHEM_ERR_NOT_FOUND) and 409 (busy / storage not ready →
 * EHEM_ERR_STATE) are both named; the FIRST failure decides the exit - here
 * the 404: exit 1 (the 409-first order is test_rm_delete_409_first). */
static void test_rm_delete_404_409(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    rm_fix f = rm_begin("");
    push_login(f.fake);
    push_key_page(f.fake, 4, 0, REPO4, 4);     /* regulars: it-a, it-b */
    assert_int_equal(fake_transport_push_response(f.fake, EHEM_OK, 404,
        NULL), 0);
    assert_int_equal(fake_transport_push_response(f.fake, EHEM_OK, 409,
        NULL), 0);
    f.ctx = ctx_with(f.fake);

    hem_keys_rm_opts ko;
    rm_fill_opts(&ko, &f);
    ko.all = 1;
    ko.assume_yes = 1;

    assert_int_equal(hem_keys_rm_run(f.ctx, &ko), HEM_KEYS_RUNTIME);
    assert_int_equal(count_deletes(f.fake), 2);

    char buf[2048];
    slurp(f.out, buf, sizeof buf);
    assert_non_null(strstr(buf, "done: 0 deleted, 2 failed"));
    slurp(f.errf, buf, sizeof buf);
    assert_non_null(strstr(buf, "EHEM_ERR_NOT_FOUND"));
    assert_non_null(strstr(buf, "EHEM_ERR_STATE"));

    rm_end(&f);
}

/* The first failed delete is a 409 (busy / storage not ready): the run
 * goes on, then exits with the device-state code 16.
 * verifies: REQ-TOOL-032 (keys rm: a delete's 409 → 16) */
static void test_rm_delete_409_first(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    rm_fix f = rm_begin("");
    push_login(f.fake);
    push_key_page(f.fake, 4, 0, REPO4, 4);     /* regulars: it-a, it-b */
    assert_int_equal(fake_transport_push_response(f.fake, EHEM_OK, 409,
        NULL), 0);
    assert_int_equal(fake_transport_push_response(f.fake, EHEM_OK, 200,
        "{}"), 0);
    f.ctx = ctx_with(f.fake);

    hem_keys_rm_opts ko;
    rm_fill_opts(&ko, &f);
    ko.all = 1;
    ko.assume_yes = 1;

    assert_int_equal(hem_keys_rm_run(f.ctx, &ko), HEM_TOOL_EXIT_STATE);
    assert_int_equal(count_deletes(f.fake), 2);

    char buf[2048];
    slurp(f.out, buf, sizeof buf);
    assert_non_null(strstr(buf, "done: 1 deleted, 1 failed"));
    slurp(f.errf, buf, sizeof buf);
    assert_non_null(strstr(buf, "EHEM_ERR_STATE"));
    assert_non_null(strstr(buf, "hem-tool status"));

    rm_end(&f);
}

/* Bulk prompt declined, no protected targets → exit 1 (user abort), no delete. */
static void test_rm_bulk_declined_aborts(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    rm_fix f = rm_begin("n\n");
    push_login(f.fake);
    push_key_page(f.fake, 4, 0, REPO4, 4);
    f.ctx = ctx_with(f.fake);

    hem_keys_rm_opts ko;
    rm_fill_opts(&ko, &f);
    ko.all = 1;                                /* not --yes → bulk prompt */

    assert_int_equal(hem_keys_rm_run(f.ctx, &ko), HEM_KEYS_RUNTIME);
    assert_int_equal(count_deletes(f.fake), 0);

    rm_end(&f);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_classifier_table),
        cmocka_unit_test(test_classifier_type_and_descr),
        cmocka_unit_test(test_keys_list_pubkey),
        cmocka_unit_test(test_keys_list_marks_and_counts),
        cmocka_unit_test(test_keys_list_no_passphrase),
        cmocka_unit_test(test_keys_list_auth_failure),
        cmocka_unit_test(test_rm_all_deletes_nonprotected),
        cmocka_unit_test(test_rm_all_type_and_descr_protection),
        cmocka_unit_test(test_rm_dry_run),
        cmocka_unit_test(test_rm_no_selection),
        cmocka_unit_test(test_rm_mutually_exclusive),
        cmocka_unit_test(test_rm_no_passphrase),
        cmocka_unit_test(test_rm_prefix_partial_protected_skipped),
        cmocka_unit_test(test_rm_protected_exact_yes_deletes),
        cmocka_unit_test(test_rm_protected_exact_declined),
        cmocka_unit_test(test_rm_yes_skips_bulk_not_protected),
        cmocka_unit_test(test_rm_delete_failure_continues),
        cmocka_unit_test(test_rm_delete_404_409),
        cmocka_unit_test(test_rm_delete_409_first),
        cmocka_unit_test(test_rm_bulk_declined_aborts),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}
