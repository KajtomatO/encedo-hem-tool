/*
 * test_hpke_envelope.c — the HPKE sealed-message envelope of hem-tool
 * (hpke_cmd.c hem_hpke_envelope_write / _parse), no device involved.
 *
 * verifies: REQ-TOOL-043 (every vector of conformance/hpke-envelope.json -
 *           the file itself, read at run time: each `write` vector's suite,
 *           enc and ct give exactly its text; each `read` vector is accepted
 *           with exactly its kdf / aead / enc / ct, or refused; every
 *           envelope the writer produces reads back to the same values; an
 *           input over 8192 bytes, a NUL byte and a non-ASCII byte are
 *           refused)
 */
#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <cmocka.h>

#include "hpke_cmd.h"
#include "json.h"      /* the SDK's internal JSON reader (test support) */

#ifndef HEM_CONFORMANCE_DIR
#error "HEM_CONFORMANCE_DIR must name the repository's conformance/ directory"
#endif

static char *g_doc_text;
static ehem_json *g_doc;

static int setup(void **state)
{
    FILE *f = fopen(HEM_CONFORMANCE_DIR "/hpke-envelope.json", "rb");
    long n;
    (void)state;
    if (f == NULL) {
        return -1;
    }
    fseek(f, 0, SEEK_END);
    n = ftell(f);
    rewind(f);
    g_doc_text = malloc((size_t)n + 1);
    if (g_doc_text == NULL || fread(g_doc_text, 1, (size_t)n, f) != (size_t)n) {
        fclose(f);
        return -1;
    }
    fclose(f);
    g_doc_text[n] = '\0';
    g_doc = ehem_json_parse(g_doc_text, (size_t)n);
    return g_doc != NULL ? 0 : -1;
}

static int teardown(void **state)
{
    (void)state;
    ehem_json_free(g_doc);
    free(g_doc_text);
    return 0;
}

static int hexval(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    return -1;
}

/* Lowercase hex -> heap bytes (*n set). */
static uint8_t *unhex(const char *h, size_t *n)
{
    size_t len = strlen(h), i;
    uint8_t *b = malloc(len / 2 + 1);
    assert_non_null(b);
    assert_int_equal(len % 2, 0);
    for (i = 0; i < len / 2; i++) {
        int a = hexval(h[2 * i]), c = hexval(h[2 * i + 1]);
        assert_true(a >= 0 && c >= 0);
        b[i] = (uint8_t)(a << 4 | c);
    }
    *n = len / 2;
    return b;
}

static const char *str_of(const ehem_json *o, const char *key)
{
    const char *s = NULL;
    assert_true(ehem_json_get_string(o, key, &s));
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
    *n = (size_t)len;
    return b;
}

static void suite_of(const ehem_json *v, ehem_hpke_suite *s)
{
    const ehem_json *j = ehem_json_get(v, "suite");
    assert_non_null(j);
    memset(s, 0, sizeof *s);
    snprintf(s->kem, sizeof s->kem, "%s", str_of(j, "kem"));
    snprintf(s->kdf, sizeof s->kdf, "%s", str_of(j, "kdf"));
    snprintf(s->aead, sizeof s->aead, "%s", str_of(j, "aead"));
    s->kem_id = (uint16_t)strtoul(str_of(j, "kem_id"), NULL, 16);
    s->kdf_id = (uint16_t)strtoul(str_of(j, "kdf_id"), NULL, 16);
    s->aead_id = (uint16_t)strtoul(str_of(j, "aead_id"), NULL, 16);
}

/* Every write vector: the writer's bytes are exactly `text`; and the text
 * reads back to the same kdf / aead / enc / ct (round trip). */
static void test_write_vectors(void **state)
{
    const ehem_json *w = ehem_json_get(g_doc, "write");
    static hem_hpke_envelope env;
    size_t i, count;
    (void)state;

    assert_non_null(w);
    count = ehem_json_array_size(w);
    assert_true(count >= 2);   /* X25519 (enc 32 B) and X-Wing (enc 1120 B) */
    for (i = 0; i < count; i++) {
        const ehem_json *v = ehem_json_array_get(w, i);
        ehem_hpke_suite s;
        size_t enc_len, ct_len, out_len;
        uint8_t *enc = unhex(str_of(v, "enc"), &enc_len);
        uint8_t *ct = unhex(str_of(v, "ct"), &ct_len);
        const char *text = str_of(v, "text");
        FILE *f = tmpfile();
        char *out;
        const char *why = NULL;

        assert_non_null(f);
        suite_of(v, &s);
        assert_int_equal(hem_hpke_envelope_write(f, &s, enc, enc_len, ct,
                                                 ct_len), 0);
        out = slurp(f, &out_len);
        assert_string_equal(out, text);
        /* round trip */
        assert_int_equal(hem_hpke_envelope_parse((const uint8_t *)out,
                                                 out_len, &env, &why), 0);
        assert_string_equal(env.kdf, s.kdf);
        assert_string_equal(env.aead, s.aead);
        assert_int_equal(env.enc_len, enc_len);
        assert_memory_equal(env.enc, enc, enc_len);
        assert_int_equal(env.ct_len, ct_len);
        assert_memory_equal(env.ct, ct, ct_len);
        free(out);
        fclose(f);
        free(enc);
        free(ct);
    }
}

/* Every read vector: accepted with exactly its values, or refused. */
static void test_read_vectors(void **state)
{
    const ehem_json *r = ehem_json_get(g_doc, "read");
    static hem_hpke_envelope env;
    size_t i, count, accepted = 0, refused = 0;
    (void)state;

    assert_non_null(r);
    count = ehem_json_array_size(r);
    for (i = 0; i < count; i++) {
        const ehem_json *v = ehem_json_array_get(r, i);
        const char *name = str_of(v, "name");
        const char *text = str_of(v, "text");
        const char *expect = str_of(v, "expect");
        const char *why = NULL;
        int rc = hem_hpke_envelope_parse((const uint8_t *)text, strlen(text),
                                         &env, &why);
        if (strcmp(expect, "refused") == 0) {
            if (rc != -1) {
                fail_msg("read vector '%s' was accepted", name);
            }
            assert_non_null(why);
            refused++;
        } else {
            size_t enc_len, ct_len;
            uint8_t *enc, *ct;
            assert_string_equal(expect, "accepted");
            if (rc != 0) {
                fail_msg("read vector '%s' was refused: %s", name, why);
            }
            enc = unhex(str_of(v, "enc"), &enc_len);
            ct = unhex(str_of(v, "ct"), &ct_len);
            assert_string_equal(env.kdf, str_of(v, "kdf"));
            assert_string_equal(env.aead, str_of(v, "aead"));
            assert_int_equal(env.enc_len, enc_len);
            assert_memory_equal(env.enc, enc, enc_len);
            assert_int_equal(env.ct_len, ct_len);
            assert_memory_equal(env.ct, ct, ct_len);
            free(enc);
            free(ct);
            accepted++;
        }
    }
    /* REQ-TOOL-043's minimum: the four accepted shapes, the eight refusals */
    assert_true(accepted >= 4);
    assert_true(refused >= 8);
}

/* The limits the JSON does not carry: over 8192 bytes; a NUL or a non-ASCII
 * byte. */
static void test_reader_limits(void **state)
{
    const ehem_json *w = ehem_json_get(g_doc, "write");
    const char *text = str_of(ehem_json_array_get(w, 0), "text");
    static uint8_t buf[HEM_HPKE_ENVELOPE_MAX + 2];
    static hem_hpke_envelope env;
    size_t n = strlen(text);
    const char *why = NULL;
    (void)state;

    /* padded with trailing blank lines to exactly 8192: accepted */
    memset(buf, '\n', sizeof buf);
    memcpy(buf, text, n);
    assert_int_equal(hem_hpke_envelope_parse(buf, HEM_HPKE_ENVELOPE_MAX, &env,
                                             &why), 0);
    /* one byte more: refused */
    assert_int_equal(hem_hpke_envelope_parse(buf, HEM_HPKE_ENVELOPE_MAX + 1,
                                             &env, &why), -1);
    assert_non_null(strstr(why, "8192"));
    /* a NUL byte inside */
    memcpy(buf, text, n);
    buf[10] = 0x00;
    assert_int_equal(hem_hpke_envelope_parse(buf, n, &env, &why), -1);
    /* a non-ASCII byte */
    memcpy(buf, text, n);
    buf[n - 2] = 0xC3;
    assert_int_equal(hem_hpke_envelope_parse(buf, n, &env, &why), -1);
    assert_non_null(strstr(why, "ASCII"));
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_write_vectors),
        cmocka_unit_test(test_read_vectors),
        cmocka_unit_test(test_reader_limits),
    };
    return cmocka_run_group_tests(tests, setup, teardown);
}
