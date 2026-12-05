/*
 * test_cipher_live.c - live `cipher encrypt|decrypt|wrap|unwrap` through
 * hem-tool-core on the configured device (hem_live.h).
 *
 * verifies: REQ-TOOL-059 / REQ-TOOL-060 / REQ-TOOL-061 (live: on an AES256
 *           key, cipher encrypt --alg AES256-GCM --aad writes the
 *           hem-tool-cipher-v1 envelope (format / alg / iv / tag / ct
 *           lines); cipher decrypt of it with the same --aad prints the
 *           plaintext, exit 0; another --aad -> exit 3; AES256-CBC (no tag
 *           line) and CHACHA20-POLY1305 round trips; with two SECP256R1
 *           keys A and B, encrypt A --peer-kid B --hkdf-ctx --salt and
 *           decrypt B --peer-kid A with the same inputs -> the plaintext),
 *           REQ-TOOL-062 / REQ-TOOL-063 (live: cipher wrap of 32 bytes on an
 *           AES256 key prints one base64 line of 40 bytes; cipher unwrap of
 *           it -> the 32 bytes; a changed blob byte -> exit 3; --raw blob
 *           from a file round-trips too)
 */
#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <cmocka.h>

#include "hem_live.h"
#include "cipher_cmd.h"

static const char PT[] = "hem-tool live cipher plaintext, 41 bytes.";

static void opts_for(hem_cipher_opts *o, hl_run *r, const char *kid)
{
    memset(o, 0, sizeof *o);
    o->passphrase = hl_pw();
    o->kid = kid;
    o->out = r->out;
    o->err = r->err;
    o->in  = r->in;
    o->check_firmware = true;
}

static char *encrypt(const char *kid, const char *alg, const char *aad,
                     const char *peer, const char *ctxarg, const char *salt)
{
    hl_run r;
    hem_cipher_opts o;
    char *env;
    int rc;

    hl_begin(&r, PT, sizeof PT - 1);
    opts_for(&o, &r, kid);
    o.alg      = alg;
    o.aad      = aad;
    o.peer_kid = peer;
    o.hkdf_ctx = ctxarg;
    o.salt     = salt;
    rc = hem_cipher_encrypt_run(r.ctx, &o);
    hl_end(&r, "cipher encrypt", rc, HEM_CIPHER_OK);
    hl_expect_in(r.out_text, "format: " HEM_CIPHER_ENVELOPE_FORMAT);
    env = r.out_text;
    r.out_text = NULL;
    hl_done(&r);
    return env;
}

static void decrypt(const char *kid, const char *env, const char *aad,
                    const char *peer, const char *ctxarg, const char *salt,
                    int want)
{
    hl_run r;
    hem_cipher_opts o;
    int rc;

    hl_begin(&r, env, strlen(env));
    opts_for(&o, &r, kid);
    o.aad      = aad;
    o.peer_kid = peer;
    o.hkdf_ctx = ctxarg;
    o.salt     = salt;
    rc = hem_cipher_decrypt_run(r.ctx, &o);
    hl_end(&r, want == 0 ? "cipher decrypt" : "cipher decrypt (expected 3)",
           rc, want);
    if (want == HEM_CIPHER_OK) {
        assert_int_equal((int)r.out_len, (int)(sizeof PT - 1));
        assert_memory_equal(r.out_text, PT, sizeof PT - 1);
    } else {
        assert_int_equal((int)r.out_len, 0);
    }
    hl_done(&r);
}

static void test_stored_key(void **state)
{
    char kid[EHEM_KID_HEX_SIZE];
    char *env;
    (void)state;

    hl_keygen("AES256", NULL, kid);

    env = encrypt(kid, "AES256-GCM", "text:ehemtest-aad", NULL, NULL, NULL);
    hl_expect_in(env, "alg: AES256-GCM");
    hl_expect_in(env, "\ntag: ");
    decrypt(kid, env, "text:ehemtest-aad", NULL, NULL, NULL, HEM_CIPHER_OK);
    decrypt(kid, env, "text:ehemtest-other", NULL, NULL, NULL,
            HEM_CIPHER_NOT_DECRYPTED);
    free(env);

    env = encrypt(kid, "AES256-CBC", NULL, NULL, NULL, NULL);
    assert_null(strstr(env, "\ntag: "));
    decrypt(kid, env, NULL, NULL, NULL, NULL, HEM_CIPHER_OK);
    free(env);

    env = encrypt(kid, "CHACHA20-POLY1305", NULL, NULL, NULL, NULL);
    decrypt(kid, env, NULL, NULL, NULL, NULL, HEM_CIPHER_OK);
    free(env);
    printf("  cipher: AES256-GCM (+aad, wrong aad 3), AES256-CBC, "
           "CHACHA20-POLY1305 round trips\n");
}

static void test_peer_derived(void **state)
{
    char a[EHEM_KID_HEX_SIZE], b[EHEM_KID_HEX_SIZE];
    char *env;
    (void)state;

    hl_keygen("SECP256R1", NULL, a);
    hl_keygen("SECP256R1", NULL, b);
    env = encrypt(a, "AES128-GCM", NULL, b, "text:ehemtest-ctx", "hex:0102");
    decrypt(b, env, NULL, a, "text:ehemtest-ctx", "hex:0102", HEM_CIPHER_OK);
    decrypt(b, env, NULL, a, "text:ehemtest-xxx", "hex:0102",
            HEM_CIPHER_NOT_DECRYPTED);
    free(env);
}

static void test_wrap(void **state)
{
    char kid[EHEM_KID_HEX_SIZE];
    static const uint8_t secret[32] = {
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa,
        0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab,
        0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10
    };
    char blob_b64[128];
    uint8_t blob[64];
    size_t blob_len;
    hl_run r;
    hem_cipher_opts o;
    const char *raw_path;
    int rc;
    (void)state;

    hl_keygen("AES256", NULL, kid);

    /* wrap: one base64 line (40 bytes -> 56 characters). */
    hl_begin(&r, secret, sizeof secret);
    opts_for(&o, &r, kid);
    rc = hem_cipher_wrap_run(r.ctx, &o);
    hl_end(&r, "cipher wrap", rc, HEM_CIPHER_OK);
    hl_first_line(r.out_text, blob_b64, sizeof blob_b64);
    assert_int_equal((int)strlen(blob_b64), 56);
    hl_done(&r);

    /* unwrap of the line: the 32 bytes. */
    {
        char line[160];
        snprintf(line, sizeof line, "%s\n", blob_b64);
        hl_begin(&r, line, strlen(line));
        opts_for(&o, &r, kid);
        o.raw = true;
        rc = hem_cipher_unwrap_run(r.ctx, &o);
        hl_end(&r, "cipher unwrap", rc, HEM_CIPHER_OK);
        assert_int_equal((int)r.out_len, 32);
        assert_memory_equal(r.out_text, secret, 32);
        hl_done(&r);
    }

    /* wrap --raw, the blob changed in one byte: the integrity check. */
    hl_begin(&r, secret, sizeof secret);
    opts_for(&o, &r, kid);
    o.raw = true;
    rc = hem_cipher_wrap_run(r.ctx, &o);
    hl_end(&r, "cipher wrap --raw", rc, HEM_CIPHER_OK);
    blob_len = r.out_len;
    assert_int_equal((int)blob_len, 40);
    memcpy(blob, r.out_text, blob_len);
    hl_done(&r);

    raw_path = hl_file("wrapped", blob, blob_len);
    hl_begin(&r, NULL, 0);
    opts_for(&o, &r, kid);
    o.in_path = raw_path;
    o.raw = true;
    rc = hem_cipher_unwrap_run(r.ctx, &o);
    hl_end(&r, "cipher unwrap --in (raw)", rc, HEM_CIPHER_OK);
    assert_memory_equal(r.out_text, secret, 32);
    hl_done(&r);

    blob[10] ^= 0x01;
    raw_path = hl_file("wrapped-bad", blob, blob_len);
    hl_begin(&r, NULL, 0);
    opts_for(&o, &r, kid);
    o.in_path = raw_path;
    o.raw = true;
    rc = hem_cipher_unwrap_run(r.ctx, &o);
    hl_end(&r, "cipher unwrap (changed blob)", rc, HEM_CIPHER_UNWRAP_FAILED);
    assert_int_equal((int)r.out_len, 0);
    hl_done(&r);
    printf("  cipher wrap/unwrap: base64 and raw round trips, a changed "
           "blob -> 3\n");
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_stored_key),
        cmocka_unit_test(test_peer_derived),
        cmocka_unit_test(test_wrap),
    };

    hl_require_integration("test_cipher_live");
    return HL_RUN_GROUP(tests);
}
