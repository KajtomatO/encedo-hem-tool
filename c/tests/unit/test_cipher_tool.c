/*
 * test_cipher_tool.c - hem-tool `cipher encrypt|decrypt|wrap|unwrap`
 * (hem-tool-core cipher_cmd.c) driven offline through the fake transport,
 * with the firmware 1.3.x replies shaped as the SDK's
 * tests/unit/test_cipher.c AEAD_RESP / CBC_RESP, `{"plaintext": ...}`,
 * WRAPPED_RESP and `{"unwrapped":"AQID"}`.
 *
 * verifies: REQ-TOOL-059 (encrypt bodies: GCM + --aad {kid, msg, alg, aad};
 *           CBC {kid, msg, alg}; --peer-pub + --hkdf-ctx + --salt adds
 *           pubkey, hkdf_ctx, hkdf_salt in the SDK's order; --peer-kid
 *           ext_kid; stdout is the REQ-TOOL-061 envelope of the scripted
 *           reply, --out the same in a file; 2048-byte plaintext, 256-byte
 *           aad and 128-byte hkdf-ctx sent; every usage case exit 2 with
 *           zero requests; 400 -> 1 with the size hint, 404 -> 1 naming the
 *           KID, 406 -> 1, 409 -> 16; one login with scope keymgmt:use:KID),
 *           REQ-TOOL-060 (decrypt: a GCM envelope + --aad {kid, msg, alg,
 *           iv, tag, aad}; a CBC envelope from --in {kid, msg, alg, iv}; raw
 *           parts with a 16-byte GCM iv; the plaintext bytes on stdout or in
 *           a new 0600 --out file, an existing one 2; an empty plaintext
 *           exit 0; 406 -> 3 with the causes; 400 -> 1, 404 -> 1, 409 ->
 *           16; the usage cases exit 2 with zero requests),
 *           REQ-TOOL-062 (wrap: 16 bytes of stdin {kid, msg}; --alg AES192
 *           --iv adds alg, iv; the derived members in the SDK's order;
 *           base64 / --hex / --raw / --out; 8, 15, 17, 2056 bytes, --alg
 *           aes256, --iv hex:00, --salt without a peer -> 2 with zero
 *           requests; 16 and 2048 bytes sent; 400 -> 1 with the KEK hint,
 *           404 -> 1, 406 -> 1, 409 -> 16),
 *           REQ-TOOL-063 (unwrap: a 24-byte raw blob and wrap's base64 line,
 *           LF or CRLF, both {kid, msg}; --alg AES192 adds alg; base64 /
 *           --hex / --raw / a new 0600 --out; 406 -> 3, 400 -> 1, 404 -> 1,
 *           409 -> 16; raw 16 / 2072 bytes, a line decoding to 20 / 23
 *           bytes, text that is not base64, an existing --out -> 2 with zero
 *           requests),
 *           REQ-TOOL-037 (a device 400 is exit 1, not 2),
 *           REQ-TOOL-038 (the plaintext / key material: new file only, 0600)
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
#endif

#include "ehem/ehem.h"
#include "ehem/auth.h"
#include "ehem/crypto.h"
#include "proto_auth.h"
#include "ejwt.h"
#include "transport.h"
#include "fake_transport.h"
#include "fixtures/ejwt_login_vector.h"
#include "scope_claim.h"
#include "tool_run.h"

#include "cipher_cmd.h"
#include "tool_auth.h"

#define KID  "09bd0958e1499ecfd51ea62a3f49a84c"
#define KID2 "6e0ab7bd84cc1a0f2e4c90a5b3d1e7f2"
#define ENC_PATH    "/api/crypto/cipher/encrypt"
#define DEC_PATH    "/api/crypto/cipher/decrypt"
#define WRAP_PATH   "/api/crypto/cipher/wrap"
#define UNWRAP_PATH "/api/crypto/cipher/unwrap"

#define IV12_B64  "AAECAwQFBgcICQoL"
#define IV16_B64  "AAECAwQFBgcICQoLDA0ODw=="
#define TAG16_B64 "EBESExQVFhcYGRobHB0eHw=="
#define CT16_B64  "ICEiIyQlJicoKSorLC0uLw=="
#define IV16_HEX  "000102030405060708090a0b0c0d0e0f"
#define TAG16_HEX "101112131415161718191a1b1c1d1e1f"

static const char AEAD_RESP[] =
    "{\"ciphertext\":\"BAULDA==\",\"iv\":\"" IV12_B64 "\","
    "\"tag\":\"" TAG16_B64 "\"}";
static const char CBC_RESP[] =
    "{\"ciphertext\":\"" CT16_B64 "\",\"iv\":\"" IV16_B64 "\"}";
static const char PT_RESP[] = "{\"plaintext\":\"AQID\"}";
static const char WRAPPED_RESP[] =
    "{\"wrapped\":\"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEB\"}";
static const char UNWRAPPED_RESP[] = "{\"unwrapped\":\"AQID\"}";

static const char GCM_ENVELOPE[] =
    "format: hem-tool-cipher-v1\nalg: AES256-GCM\niv: " IV12_B64 "\n"
    "tag: " TAG16_B64 "\nct: BAULDA==\n";
static const char CBC_ENVELOPE[] =
    "format: hem-tool-cipher-v1\nalg: AES128-CBC\niv: " IV16_B64 "\n"
    "ct: " CT16_B64 "\n";

static const uint8_t PUB3[3] = { 0x0a, 0x0b, 0x0c };   /* b64 "CgsM" */
static const uint8_t ZERO24[24] = { 0 };
#define BLOB24_B64 "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
#define MSG16_B64  "AQIDBAUGBwgJCgsMDQ4PEA=="
static const uint8_t MSG16[16] = { 1, 2, 3, 4, 5, 6, 7, 8,
                                   9, 10, 11, 12, 13, 14, 15, 16 };

static char g_dir[256];
static int g_ret;
static char g_pub[300];

typedef int (*run_fn)(ehem_ctx *, const hem_cipher_opts *);

static const char *tmp_path(const char *name, char *buf, size_t cap)
{
    snprintf(buf, cap, "%s/hem-cipher-%s", g_dir, name);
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

static char *read_path(const char *path, size_t *n)
{
    FILE *f = fopen(path, "rb");
    char *b;
    assert_non_null(f);
    b = tr_slurp(f, n);
    fclose(f);
    return b;
}

static void run(tr_run *r, hem_cipher_opts *o, run_fn fn, int login,
                const tr_reply *replies, size_t n, const void *in,
                size_t in_len)
{
    tr_begin(r, login, replies, n, in, in_len);
    if (o->passphrase == NULL && !o->mobile) {
        o->passphrase = EJWT_FX_PASSPHRASE;
    }
    if (o->kid == NULL) {
        o->kid = KID;
    }
    o->out = r->out;
    o->err = r->err;
    o->in = r->in;
    g_ret = fn(r->ctx, o);
    tr_end(r);
}

/* A local refusal: exit 2, nothing sent (the firmware check is on: the
 * local checks come first), `needle` in stderr. */
static void usage_case(hem_cipher_opts *o, run_fn fn, const void *in,
                       size_t in_len, const char *needle)
{
    tr_run r;
    o->check_firmware = true;
    run(&r, o, fn, 0, NULL, 0, in, in_len);
    if (g_ret != HEM_CIPHER_USAGE) {
        fail_msg("exit %d, wanted 2 (%s): %s", g_ret, needle, r.err_text);
    }
    assert_int_equal((int)r.requests, 0);
    if (needle != NULL) {
        tr_expect_in(r.err_text, needle);
    }
    tr_done(&r);
}

/* One device status for `fn`: the exit code, stderr returned (caller frees). */
static int status_case(run_fn fn, hem_cipher_opts *o, long status,
                       const void *in, size_t in_len, char **err)
{
    tr_run r;
    const tr_reply rep[] = { { status, "{}" } };
    run(&r, o, fn, 1, rep, 1, in, in_len);
    assert_string_equal(r.out_text, "");
    *err = r.err_text;
    r.err_text = NULL;
    tr_done(&r);
    return g_ret;
}

/* --- encrypt -------------------------------------------------------------- */

static void test_encrypt_bodies_and_envelope(void **state)
{
    tr_run r;
    hem_cipher_opts o;
    const tr_reply aead[] = { { 200, AEAD_RESP } };
    const tr_reply cbc[] = { { 200, CBC_RESP } };
    char claim[128], path[300];
    char *text;
    size_t n;
    (void)state;

    /* GCM + aad: exactly {kid, msg, alg, aad}; stdout the envelope. */
    memset(&o, 0, sizeof o);
    o.alg = "AES256-GCM";
    o.aad = "text:ab";
    run(&r, &o, hem_cipher_encrypt_run, 1, aead, 1, "abc", 3);
    assert_int_equal(g_ret, HEM_CIPHER_OK);
    assert_int_equal((int)r.requests, 3);
    assert_string_equal(tr_path(&r, 2), ENC_PATH);
    assert_string_equal(tr_body(&r, 2),
                        "{\"kid\":\"" KID "\",\"msg\":\"YWJj\","
                        "\"alg\":\"AES256-GCM\",\"aad\":\"YWI=\"}");
    assert_string_equal(r.out_text, GCM_ENVELOPE);
    assert_int_equal((int)count_token_posts(r.fake), 1);
    scope_claim_of(r.fake, 1, claim, sizeof claim);
    assert_string_equal(claim, "\"keymgmt:use:" KID "\"");
    tr_done(&r);

    /* CBC: {kid, msg, alg}; the envelope has no tag line. */
    memset(&o, 0, sizeof o);
    o.alg = "AES128-CBC";
    run(&r, &o, hem_cipher_encrypt_run, 1, cbc, 1, "abc", 3);
    assert_int_equal(g_ret, HEM_CIPHER_OK);
    assert_string_equal(tr_body(&r, 2),
                        "{\"kid\":\"" KID "\",\"msg\":\"YWJj\","
                        "\"alg\":\"AES128-CBC\"}");
    assert_string_equal(r.out_text, CBC_ENVELOPE);
    tr_done(&r);

    /* The derived key: pubkey, hkdf_ctx, hkdf_salt in the SDK's order. */
    memset(&o, 0, sizeof o);
    o.alg = "AES256-GCM";
    o.peer_pub = g_pub;
    o.hkdf_ctx = "text:ctx";
    o.salt = "text:sa";
    run(&r, &o, hem_cipher_encrypt_run, 1, aead, 1, "abc", 3);
    assert_int_equal(g_ret, HEM_CIPHER_OK);
    assert_string_equal(tr_body(&r, 2),
                        "{\"kid\":\"" KID "\",\"msg\":\"YWJj\","
                        "\"alg\":\"AES256-GCM\",\"pubkey\":\"CgsM\","
                        "\"hkdf_ctx\":\"Y3R4\",\"hkdf_salt\":\"c2E=\"}");
    tr_done(&r);

    /* --peer-kid: ext_kid; --out: the envelope in the file, stdout empty. */
    tmp_path("env.txt", path, sizeof path);
    remove(path);
    memset(&o, 0, sizeof o);
    o.alg = "CHACHA20-POLY1305";
    o.peer_kid = KID2;
    o.out_path = path;
    run(&r, &o, hem_cipher_encrypt_run, 1, aead, 1, "abc", 3);
    assert_int_equal(g_ret, HEM_CIPHER_OK);
    assert_string_equal(tr_body(&r, 2),
                        "{\"kid\":\"" KID "\",\"msg\":\"YWJj\","
                        "\"alg\":\"CHACHA20-POLY1305\",\"ext_kid\":\"" KID2
                        "\"}");
    assert_string_equal(r.out_text, "");
    tr_done(&r);
    text = read_path(path, &n);
    tr_expect_in(text, "alg: CHACHA20-POLY1305\n");
    tr_expect_in(text, "tag: " TAG16_B64 "\n");
    free(text);
    remove(path);
}

static void test_encrypt_limits_sent(void **state)
{
    tr_run r;
    hem_cipher_opts o;
    const tr_reply aead[] = { { 200, AEAD_RESP } };
    static uint8_t msg[EHEM_CIPHER_MSG_MAX];
    static uint8_t aad[EHEM_CIPHER_AAD_MAX];
    static uint8_t hctx[EHEM_HKDF_CTX_MAX];
    char aad_path[300], ctx_path[300], aad_arg[320], ctx_arg[320];
    (void)state;

    memset(msg, 'm', sizeof msg);
    memset(aad, 'a', sizeof aad);
    memset(hctx, 'c', sizeof hctx);
    write_path(tmp_path("aad256", aad_path, sizeof aad_path), aad, sizeof aad);
    write_path(tmp_path("ctx128", ctx_path, sizeof ctx_path), hctx,
               sizeof hctx);
    snprintf(aad_arg, sizeof aad_arg, "file:%s", aad_path);
    snprintf(ctx_arg, sizeof ctx_arg, "file:%s", ctx_path);
    memset(&o, 0, sizeof o);
    o.alg = "AES128-GCM";
    o.aad = aad_arg;
    o.peer_kid = KID2;
    o.hkdf_ctx = ctx_arg;
    run(&r, &o, hem_cipher_encrypt_run, 1, aead, 1, msg, sizeof msg);
    assert_int_equal(g_ret, HEM_CIPHER_OK);
    assert_int_equal((int)r.requests, 3);
    tr_done(&r);
    remove(aad_path);
    remove(ctx_path);
}

static void test_encrypt_usage(void **state)
{
    hem_cipher_opts o;
    static uint8_t big[EHEM_CIPHER_MSG_MAX + 1];
    char bigpub[300], badout[300];
    static uint8_t pub68[68];
    (void)state;

    write_path(tmp_path("pub68", bigpub, sizeof bigpub), pub68, sizeof pub68);
    tmp_path("no-such-dir/env.txt", badout, sizeof badout);

#define RESET() memset(&o, 0, sizeof o); o.alg = "AES256-GCM"
#define ENC hem_cipher_encrypt_run
    RESET(); o.kid = "123";          usage_case(&o, ENC, "abc", 3, "32 hex");
    RESET(); o.alg = NULL;           usage_case(&o, ENC, "abc", 3, "needs --alg ALG");
    RESET(); o.alg = "aes256-gcm";   usage_case(&o, ENC, "abc", 3, "exactly so");
    RESET(); o.alg = "AES256-ECB";   usage_case(&o, ENC, "abc", 3, "ECB");
    RESET(); o.peer_kid = KID2; o.peer_pub = g_pub;
    usage_case(&o, ENC, "abc", 3, "one peer");
    RESET(); o.hkdf_ctx = "text:c";  usage_case(&o, ENC, "abc", 3, "need --peer-kid");
    RESET(); o.salt = "text:s";      usage_case(&o, ENC, "abc", 3, "need --peer-kid");
    RESET(); o.peer_kid = KID2; o.hkdf_ctx = "text:encedo-x";
    usage_case(&o, ENC, "abc", 3, "reserved");
    RESET(); o.peer_kid = KID2; o.hkdf_ctx = "ctx";
    usage_case(&o, ENC, "abc", 3, "text:ctx");
    RESET(); o.alg = "AES256-CBC"; o.aad = "text:ab";
    usage_case(&o, ENC, "abc", 3, "CBC authenticates nothing");
    RESET(); o.aad = "ab";           usage_case(&o, ENC, "abc", 3, "text:ab");
    RESET();                         usage_case(&o, ENC, NULL, 0, "empty plaintext");
    RESET();                         usage_case(&o, ENC, big, sizeof big, "2048");
    RESET(); o.peer_pub = bigpub;    usage_case(&o, ENC, "abc", 3, "1..67 bytes");
    RESET(); o.out_path = badout;    usage_case(&o, ENC, "abc", 3, "--out");
#undef ENC
#undef RESET
    remove(bigpub);
}

static void test_encrypt_statuses(void **state)
{
    hem_cipher_opts o;
    char *err;
    (void)state;

    memset(&o, 0, sizeof o);
    o.alg = "AES256-GCM";
    assert_int_equal(status_case(hem_cipher_encrypt_run, &o, 400, "abc", 3,
                                 &err), HEM_CIPHER_RUNTIME);     /* not 2 */
    tr_expect_in(err, "the device rejected the request");
    tr_expect_in(err, "AES key of exactly the cipher's size");
    free(err);
    memset(&o, 0, sizeof o);
    o.alg = "AES256-GCM";
    o.peer_kid = KID2;
    assert_int_equal(status_case(hem_cipher_encrypt_run, &o, 400, "abc", 3,
                                 &err), HEM_CIPHER_RUNTIME);
    tr_expect_in(err, "ECDH private key");
    free(err);
    memset(&o, 0, sizeof o);
    o.alg = "AES256-GCM";
    assert_int_equal(status_case(hem_cipher_encrypt_run, &o, 404, "abc", 3,
                                 &err), HEM_CIPHER_RUNTIME);
    tr_expect_in(err, "key not found: " KID);
    free(err);
    memset(&o, 0, sizeof o);
    o.alg = "AES256-GCM";
    o.peer_kid = KID2;
    assert_int_equal(status_case(hem_cipher_encrypt_run, &o, 406, "abc", 3,
                                 &err), HEM_CIPHER_RUNTIME);
    tr_expect_in(err, "lacks ECDH");
    free(err);
    memset(&o, 0, sizeof o);
    o.alg = "AES256-GCM";
    assert_int_equal(status_case(hem_cipher_encrypt_run, &o, 409, "abc", 3,
                                 &err), HEM_TOOL_EXIT_STATE);
    free(err);
}

/* --- decrypt -------------------------------------------------------------- */

static void test_decrypt_bodies(void **state)
{
    tr_run r;
    hem_cipher_opts o;
    const tr_reply pt[] = { { 200, PT_RESP } };
    const tr_reply empty[] = { { 200, "{\"plaintext\":\"\"}" } };
    char env_path[300], ct_path[300], out_path[300];
    char *text;
    size_t n;
    (void)state;

    /* A GCM envelope on stdin + --aad: {kid, msg, alg, iv, tag, aad}. */
    memset(&o, 0, sizeof o);
    o.aad = "text:ab";
    run(&r, &o, hem_cipher_decrypt_run, 1, pt, 1, GCM_ENVELOPE,
        strlen(GCM_ENVELOPE));
    assert_int_equal(g_ret, HEM_CIPHER_OK);
    assert_string_equal(tr_path(&r, 2), DEC_PATH);
    assert_string_equal(tr_body(&r, 2),
                        "{\"kid\":\"" KID "\",\"msg\":\"BAULDA==\","
                        "\"alg\":\"AES256-GCM\",\"iv\":\"" IV12_B64 "\","
                        "\"tag\":\"" TAG16_B64 "\",\"aad\":\"YWI=\"}");
    assert_int_equal((int)r.out_len, 3);
    assert_memory_equal(r.out_text, "\x01\x02\x03", 3);
    assert_int_equal((int)count_token_posts(r.fake), 1);
    tr_done(&r);

    /* A CBC envelope from --in with a peer: {kid, msg, alg, iv, pubkey}. */
    write_path(tmp_path("cbc.env", env_path, sizeof env_path), CBC_ENVELOPE,
               strlen(CBC_ENVELOPE));
    memset(&o, 0, sizeof o);
    o.in_path = env_path;
    o.peer_pub = g_pub;
    run(&r, &o, hem_cipher_decrypt_run, 1, pt, 1, NULL, 0);
    assert_int_equal(g_ret, HEM_CIPHER_OK);
    assert_string_equal(tr_body(&r, 2),
                        "{\"kid\":\"" KID "\",\"msg\":\"" CT16_B64 "\","
                        "\"alg\":\"AES128-CBC\",\"iv\":\"" IV16_B64 "\","
                        "\"pubkey\":\"CgsM\"}");
    tr_done(&r);
    remove(env_path);

    /* Raw parts: a 16-byte GCM iv and the tag; the plaintext in a new
     * 0600 --out file, stdout empty. */
    write_path(tmp_path("ct.bin", ct_path, sizeof ct_path), "\x04\x05\x0b\x0c",
               4);
    tmp_path("pt.bin", out_path, sizeof out_path);
    remove(out_path);
    memset(&o, 0, sizeof o);
    o.alg = "AES128-GCM";
    o.iv = "hex:" IV16_HEX;
    o.tag = "hex:" TAG16_HEX;
    o.ct_path = ct_path;
    o.out_path = out_path;
#ifndef _WIN32
    {
        mode_t old = umask(0);
        run(&r, &o, hem_cipher_decrypt_run, 1, pt, 1, NULL, 0);
        umask(old);
    }
    {
        struct stat st;
        assert_int_equal(stat(out_path, &st), 0);
        assert_int_equal((int)(st.st_mode & 0777), 0600);
    }
#else
    run(&r, &o, hem_cipher_decrypt_run, 1, pt, 1, NULL, 0);
#endif
    assert_int_equal(g_ret, HEM_CIPHER_OK);
    assert_string_equal(tr_body(&r, 2),
                        "{\"kid\":\"" KID "\",\"msg\":\"BAULDA==\","
                        "\"alg\":\"AES128-GCM\",\"iv\":\"" IV16_B64 "\","
                        "\"tag\":\"" TAG16_B64 "\"}");
    assert_int_equal((int)r.out_len, 0);
    tr_done(&r);
    text = read_path(out_path, &n);
    assert_int_equal((int)n, 3);
    assert_memory_equal(text, "\x01\x02\x03", 3);
    free(text);

    /* The --out path exists now: 2, nothing sent. */
    memset(&o, 0, sizeof o);
    o.out_path = out_path;
    usage_case(&o, hem_cipher_decrypt_run, GCM_ENVELOPE, strlen(GCM_ENVELOPE),
               "new file only");
    remove(out_path);
    remove(ct_path);

    /* An empty plaintext (one all-padding CBC block): 0, no bytes. */
    memset(&o, 0, sizeof o);
    run(&r, &o, hem_cipher_decrypt_run, 1, empty, 1, CBC_ENVELOPE,
        strlen(CBC_ENVELOPE));
    assert_int_equal(g_ret, HEM_CIPHER_OK);
    assert_int_equal((int)r.out_len, 0);
    tr_done(&r);
}

static void test_decrypt_statuses(void **state)
{
    hem_cipher_opts o;
    char *err;
    (void)state;

    memset(&o, 0, sizeof o);
    assert_int_equal(status_case(hem_cipher_decrypt_run, &o, 406, GCM_ENVELOPE,
                                 strlen(GCM_ENVELOPE), &err),
                     HEM_CIPHER_NOT_DECRYPTED);
    tr_expect_in(err, "the ciphertext did not decrypt");
    assert_null(strstr(err, "CBC: a wrong padding"));
    free(err);
    memset(&o, 0, sizeof o);
    assert_int_equal(status_case(hem_cipher_decrypt_run, &o, 406, CBC_ENVELOPE,
                                 strlen(CBC_ENVELOPE), &err),
                     HEM_CIPHER_NOT_DECRYPTED);
    tr_expect_in(err, "CBC: a wrong padding");
    free(err);
    memset(&o, 0, sizeof o);
    assert_int_equal(status_case(hem_cipher_decrypt_run, &o, 400, GCM_ENVELOPE,
                                 strlen(GCM_ENVELOPE), &err),
                     HEM_CIPHER_RUNTIME);
    tr_expect_in(err, "the device rejected the request");
    free(err);
    memset(&o, 0, sizeof o);
    assert_int_equal(status_case(hem_cipher_decrypt_run, &o, 404, GCM_ENVELOPE,
                                 strlen(GCM_ENVELOPE), &err),
                     HEM_CIPHER_RUNTIME);
    tr_expect_in(err, "key not found: " KID);
    free(err);
    memset(&o, 0, sizeof o);
    assert_int_equal(status_case(hem_cipher_decrypt_run, &o, 409, GCM_ENVELOPE,
                                 strlen(GCM_ENVELOPE), &err),
                     HEM_TOOL_EXIT_STATE);
    free(err);
}

static void test_decrypt_usage(void **state)
{
    hem_cipher_opts o;
    char ct17[300], ct_big[300], ct4[300];
    static uint8_t big[EHEM_CIPHER_CT_MAX + 1];
    static const char NO_TAG[] =
        "format: hem-tool-cipher-v1\nalg: AES256-GCM\niv: " IV12_B64 "\n"
        "ct: BAULDA==\n";
    (void)state;

    write_path(tmp_path("ct17", ct17, sizeof ct17), big, 17);
    write_path(tmp_path("ctbig", ct_big, sizeof ct_big), big, sizeof big);
    write_path(tmp_path("ct4", ct4, sizeof ct4), big, 4);

#define RESET() memset(&o, 0, sizeof o)
#define DEC hem_cipher_decrypt_run
#define GCM GCM_ENVELOPE, strlen(GCM_ENVELOPE)
    RESET(); o.kid = "x";                 usage_case(&o, DEC, GCM, "32 hex");
    RESET();                              usage_case(&o, DEC, NO_TAG, strlen(NO_TAG), "envelope is refused");
    RESET();                              usage_case(&o, DEC, "junk", 4, "format: hem-tool-cipher-v1");
    RESET(); o.alg = "AES256-GCM";        usage_case(&o, DEC, GCM, "go with --ct FILE");
    RESET(); o.iv = "hex:00";             usage_case(&o, DEC, GCM, "go with --ct FILE");
    RESET(); o.ct_path = ct4; o.in_path = ct4;
    usage_case(&o, DEC, NULL, 0, "not both");
    RESET(); o.ct_path = ct4; o.alg = "AES256-GCM";
    usage_case(&o, DEC, NULL, 0, "--iv BYTES");
    RESET(); o.ct_path = ct4; o.alg = "AES256-GCM"; o.iv = "hex:00";
    usage_case(&o, DEC, NULL, 0, "12 (or 16)");
    RESET(); o.ct_path = ct4; o.alg = "CHACHA20-POLY1305"; o.iv = "hex:" IV16_HEX;
    o.tag = "hex:" TAG16_HEX;             usage_case(&o, DEC, NULL, 0, "12-byte iv");
    RESET(); o.ct_path = ct4; o.alg = "AES256-GCM"; o.iv = "b64:" IV12_B64;
    usage_case(&o, DEC, NULL, 0, "needs --tag");
    RESET(); o.ct_path = ct4; o.alg = "AES256-GCM"; o.iv = "b64:" IV12_B64;
    o.tag = "hex:00";                     usage_case(&o, DEC, NULL, 0, "16 bytes");
    RESET(); o.ct_path = ct17; o.alg = "AES256-CBC"; o.iv = "hex:" IV16_HEX;
    o.tag = "hex:" TAG16_HEX;             usage_case(&o, DEC, NULL, 0, "CBC has no tag");
    RESET(); o.ct_path = ct17; o.alg = "AES256-CBC"; o.iv = "hex:" IV16_HEX;
    usage_case(&o, DEC, NULL, 0, "whole 16-byte blocks");
    RESET(); o.ct_path = ct_big; o.alg = "AES256-GCM"; o.iv = "b64:" IV12_B64;
    o.tag = "hex:" TAG16_HEX;             usage_case(&o, DEC, NULL, 0, "1..2064");
    RESET(); o.aad = "text:ab";           usage_case(&o, DEC, CBC_ENVELOPE, strlen(CBC_ENVELOPE), "CBC authenticates nothing");
    RESET(); o.salt = "text:s";           usage_case(&o, DEC, GCM, "need --peer-kid");
#undef GCM
#undef DEC
#undef RESET
    remove(ct17);
    remove(ct_big);
    remove(ct4);
}

/* --- wrap / unwrap -------------------------------------------------------- */

static void test_wrap(void **state)
{
    tr_run r;
    hem_cipher_opts o;
    const tr_reply w[] = { { 200, WRAPPED_RESP } };
    static uint8_t m2048[EHEM_WRAP_MSG_MAX];
    char path[300];
    char *text;
    size_t n;
    (void)state;

    /* 16 bytes of stdin: exactly {kid, msg}; base64 + newline. */
    memset(&o, 0, sizeof o);
    run(&r, &o, hem_cipher_wrap_run, 1, w, 1, MSG16, sizeof MSG16);
    assert_int_equal(g_ret, HEM_CIPHER_OK);
    assert_string_equal(tr_path(&r, 2), WRAP_PATH);
    assert_string_equal(tr_body(&r, 2),
                        "{\"kid\":\"" KID "\",\"msg\":\"" MSG16_B64 "\"}");
    assert_string_equal(r.out_text, "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEB\n");
    tr_done(&r);

    /* --alg AES192 --iv: alg and iv members; --hex. */
    memset(&o, 0, sizeof o);
    o.alg = "AES192";
    o.iv = "hex:0909090909090909";
    o.hex = true;
    run(&r, &o, hem_cipher_wrap_run, 1, w, 1, MSG16, sizeof MSG16);
    assert_int_equal(g_ret, HEM_CIPHER_OK);
    assert_string_equal(tr_body(&r, 2),
                        "{\"kid\":\"" KID "\",\"msg\":\"" MSG16_B64 "\","
                        "\"alg\":\"AES192\",\"iv\":\"CQkJCQkJCQk=\"}");
    assert_string_equal(r.out_text, "010101010101010101010101"
                                    "010101010101010101010101\n");
    tr_done(&r);

    /* The derived KEK: pubkey, hkdf_ctx, hkdf_salt; --raw. */
    memset(&o, 0, sizeof o);
    o.peer_pub = g_pub;
    o.hkdf_ctx = "text:ctx";
    o.salt = "text:sa";
    o.raw = true;
    run(&r, &o, hem_cipher_wrap_run, 1, w, 1, MSG16, sizeof MSG16);
    assert_int_equal(g_ret, HEM_CIPHER_OK);
    assert_string_equal(tr_body(&r, 2),
                        "{\"kid\":\"" KID "\",\"msg\":\"" MSG16_B64 "\","
                        "\"pubkey\":\"CgsM\",\"hkdf_ctx\":\"Y3R4\","
                        "\"hkdf_salt\":\"c2E=\"}");
    assert_int_equal((int)r.out_len, 24);
    tr_done(&r);

    /* --out: the raw blob in the file; a 2048-byte input is sent. */
    tmp_path("blob.bin", path, sizeof path);
    remove(path);
    memset(&o, 0, sizeof o);
    o.out_path = path;
    run(&r, &o, hem_cipher_wrap_run, 1, w, 1, m2048, sizeof m2048);
    assert_int_equal(g_ret, HEM_CIPHER_OK);
    assert_int_equal((int)r.requests, 3);
    assert_int_equal((int)r.out_len, 0);
    tr_done(&r);
    text = read_path(path, &n);
    assert_int_equal((int)n, 24);
    free(text);
    remove(path);
}

static void test_wrap_usage_and_statuses(void **state)
{
    hem_cipher_opts o;
    static uint8_t m[EHEM_WRAP_MSG_MAX + 8];
    char *err;
    (void)state;

#define RESET() memset(&o, 0, sizeof o)
#define WRAP hem_cipher_wrap_run
    RESET();                       usage_case(&o, WRAP, m, 8, "16..2048");
    RESET();                       usage_case(&o, WRAP, m, 15, "16..2048");
    RESET();                       usage_case(&o, WRAP, m, 17, "whole 8-byte");
    RESET();                       usage_case(&o, WRAP, m, sizeof m, "more than");
    RESET(); o.alg = "aes256";     usage_case(&o, WRAP, m, 16, "AES128, AES192 or AES256");
    RESET(); o.alg = "AES256-GCM"; usage_case(&o, WRAP, m, 16, "AES128, AES192 or AES256");
    RESET(); o.iv = "hex:00";      usage_case(&o, WRAP, m, 16, "8-byte RFC 3394");
    RESET(); o.salt = "text:s";    usage_case(&o, WRAP, m, 16, "need --peer-kid");
    RESET(); o.hex = true; o.raw = true;
    usage_case(&o, WRAP, m, 16, "mutually exclusive");

    RESET();
    assert_int_equal(status_case(WRAP, &o, 400, m, 16, &err),
                     HEM_CIPHER_RUNTIME);
    tr_expect_in(err, "an AES128 key needs --alg AES128");
    free(err);
    RESET();
    assert_int_equal(status_case(WRAP, &o, 404, m, 16, &err),
                     HEM_CIPHER_RUNTIME);
    tr_expect_in(err, "key not found: " KID);
    free(err);
    RESET();
    assert_int_equal(status_case(WRAP, &o, 406, m, 16, &err),
                     HEM_CIPHER_RUNTIME);
    free(err);
    RESET();
    assert_int_equal(status_case(WRAP, &o, 409, m, 16, &err),
                     HEM_TOOL_EXIT_STATE);
    free(err);
#undef WRAP
#undef RESET
}

static void test_unwrap(void **state)
{
    tr_run r;
    hem_cipher_opts o;
    const tr_reply u[] = { { 200, UNWRAPPED_RESP } };
    static const char LINE_LF[] = BLOB24_B64 "\n";
    static const char LINE_CRLF[] = BLOB24_B64 "\r\n";
    const char *const inputs[] = { (const char *)ZERO24, LINE_LF, LINE_CRLF };
    const size_t lens[] = { sizeof ZERO24, sizeof LINE_LF - 1,
                            sizeof LINE_CRLF - 1 };
    char path[300];
    char *text;
    size_t i, n;
    (void)state;

    /* The raw blob and wrap's line (LF / CRLF): exactly {kid, msg}. */
    for (i = 0; i < 3; i++) {
        memset(&o, 0, sizeof o);
        run(&r, &o, hem_cipher_unwrap_run, 1, u, 1, inputs[i], lens[i]);
        assert_int_equal(g_ret, HEM_CIPHER_OK);
        assert_string_equal(tr_path(&r, 2), UNWRAP_PATH);
        assert_string_equal(tr_body(&r, 2),
                            "{\"kid\":\"" KID "\",\"msg\":\"" BLOB24_B64
                            "\"}");
        assert_string_equal(r.out_text, "AQID\n");
        tr_done(&r);
    }

    /* --alg AES192 + --hex. */
    memset(&o, 0, sizeof o);
    o.alg = "AES192";
    o.hex = true;
    run(&r, &o, hem_cipher_unwrap_run, 1, u, 1, ZERO24, sizeof ZERO24);
    assert_string_equal(tr_body(&r, 2),
                        "{\"kid\":\"" KID "\",\"msg\":\"" BLOB24_B64 "\","
                        "\"alg\":\"AES192\"}");
    assert_string_equal(r.out_text, "010203\n");
    tr_done(&r);

    /* --raw */
    memset(&o, 0, sizeof o);
    o.raw = true;
    run(&r, &o, hem_cipher_unwrap_run, 1, u, 1, ZERO24, sizeof ZERO24);
    assert_int_equal((int)r.out_len, 3);
    assert_memory_equal(r.out_text, "\x01\x02\x03", 3);
    tr_done(&r);

    /* A new 0600 --out file; the same path again is 2. */
    tmp_path("km.bin", path, sizeof path);
    remove(path);
    memset(&o, 0, sizeof o);
    o.out_path = path;
#ifndef _WIN32
    {
        mode_t old = umask(0);
        run(&r, &o, hem_cipher_unwrap_run, 1, u, 1, ZERO24, sizeof ZERO24);
        umask(old);
    }
    {
        struct stat st;
        assert_int_equal(stat(path, &st), 0);
        assert_int_equal((int)(st.st_mode & 0777), 0600);
    }
#else
    run(&r, &o, hem_cipher_unwrap_run, 1, u, 1, ZERO24, sizeof ZERO24);
#endif
    assert_int_equal(g_ret, HEM_CIPHER_OK);
    assert_int_equal((int)r.out_len, 0);
    tr_done(&r);
    text = read_path(path, &n);
    assert_int_equal((int)n, 3);
    free(text);
    memset(&o, 0, sizeof o);
    o.out_path = path;
    usage_case(&o, hem_cipher_unwrap_run, ZERO24, sizeof ZERO24,
               "new file only");
    remove(path);
}

static void test_unwrap_usage_and_statuses(void **state)
{
    hem_cipher_opts o;
    static uint8_t m[2072];
    /* base64 of 20 and of 23 zero bytes, each with its LF */
    static const char L20[] = "AAAAAAAAAAAAAAAAAAAAAAAAAAA=\n";
    static const char L23[] = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n";
    static const char NOTB64[] = "this is not base64!\n";
    char *err;
    (void)state;

#define RESET() memset(&o, 0, sizeof o)
#define UNWRAP hem_cipher_unwrap_run
    RESET();  usage_case(&o, UNWRAP, m, 16, "24..2064");
    RESET();  usage_case(&o, UNWRAP, m, sizeof m, "longer than 2064");
    RESET();  usage_case(&o, UNWRAP, L20, sizeof L20 - 1, "24..2064");
    RESET();  usage_case(&o, UNWRAP, NOTB64, sizeof NOTB64 - 1, "neither a raw blob");
    RESET(); o.iv = "hex:00"; usage_case(&o, UNWRAP, m, 24, "8-byte RFC 3394");

    RESET();
    assert_int_equal(status_case(UNWRAP, &o, 406, m, 24, &err),
                     HEM_CIPHER_UNWRAP_FAILED);
    tr_expect_in(err, "the RFC 3394 integrity check failed");
    free(err);
    RESET();
    assert_int_equal(status_case(UNWRAP, &o, 400, m, 24, &err),
                     HEM_CIPHER_RUNTIME);
    free(err);
    RESET();
    assert_int_equal(status_case(UNWRAP, &o, 404, m, 24, &err),
                     HEM_CIPHER_RUNTIME);
    tr_expect_in(err, "key not found: " KID);
    free(err);
    RESET();
    assert_int_equal(status_case(UNWRAP, &o, 409, m, 24, &err),
                     HEM_TOOL_EXIT_STATE);
    free(err);
    /* 23 decoded bytes: not whole blocks (the line itself is 33 chars). */
    RESET();  usage_case(&o, UNWRAP, L23, sizeof L23 - 1, "24..2064");
#undef UNWRAP
#undef RESET
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_encrypt_bodies_and_envelope),
        cmocka_unit_test(test_encrypt_limits_sent),
        cmocka_unit_test(test_encrypt_usage),
        cmocka_unit_test(test_encrypt_statuses),
        cmocka_unit_test(test_decrypt_bodies),
        cmocka_unit_test(test_decrypt_statuses),
        cmocka_unit_test(test_decrypt_usage),
        cmocka_unit_test(test_wrap),
        cmocka_unit_test(test_wrap_usage_and_statuses),
        cmocka_unit_test(test_unwrap),
        cmocka_unit_test(test_unwrap_usage_and_statuses),
    };
    const char *tmp = getenv("TMPDIR");
    int rc;
    snprintf(g_dir, sizeof g_dir, "%s", (tmp != NULL && tmp[0] != '\0')
                                            ? tmp : ".");
    tmp_path("peer.pub", g_pub, sizeof g_pub);
    write_path(g_pub, PUB3, sizeof PUB3);
    rc = cmocka_run_group_tests(tests, NULL, NULL);
    remove(g_pub);
    return rc;
}
