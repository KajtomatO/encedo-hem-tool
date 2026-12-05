/*
 * test_bytes_arg.c — the BYTES option values (bytes_arg.c), offline.
 *
 * verifies: REQ-TOOL-040 (hex: / b64: / file: / text:, an unprefixed value
 *           refused with the text: spelling named; an empty value is absent;
 *           strict hex and padded base64; file: binary-safe and read no
 *           further than one byte past the limit; the limit exact at cap,
 *           refused at cap + 1 for every form; the decoding table is
 *           conformance/byte-values.json - every vector is a row below and
 *           the conformance_sync gate checks that)
 */
#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <cmocka.h>

#include "bytes_arg.h"

#ifndef HEM_TEST_TMPDIR
#define HEM_TEST_TMPDIR "."
#endif

/* conformance/byte-values.json, one row per vector:
 * { value, file content (hex; "" = none or empty), expect }. {FILE} is a
 * temporary file holding the content, {MISSING} a path that does not exist. */
static const struct { const char *value, *file, *expect; } VECTORS[] = {
    { "text:abc", "", "616263" },
    { "text:hex:00", "", "6865783a3030" },
    { "hex:00FF", "", "00ff" },
    { "hex:00ff", "", "00ff" },
    { "b64:AAE=", "", "0001" },
    { "b64:AAEC", "", "000102" },
    { "file:{FILE}", "000aff", "000aff" },
    { "", "", "absent" },
    { "hex:", "", "absent" },
    { "b64:", "", "absent" },
    { "text:", "", "absent" },
    { "file:{FILE}", "", "absent" },
    { "abc", "", "refused" },
    { "hex00ff", "", "refused" },
    { "file.bin", "", "refused" },
    { "HEX:00", "", "refused" },
    { "hex:0", "", "refused" },
    { "hex:zz", "", "refused" },
    { "hex:00 11", "", "refused" },
    { "b64:AAE", "", "refused" },
    { "b64:A A=", "", "refused" },
    { "b64:AAE=AAE=", "", "refused" },
    { "file:{MISSING}", "", "refused" },
    { "file:", "", "refused" },
};

static char g_file[512];
static char g_missing[512];

static void write_file(const char *path, const uint8_t *b, size_t n)
{
    FILE *f = fopen(path, "wb");
    assert_non_null(f);
    if (n > 0) {
        assert_int_equal(fwrite(b, 1, n, f), n);
    }
    assert_int_equal(fclose(f), 0);
}

static size_t unhex(const char *h, uint8_t *b)
{
    size_t n = strlen(h) / 2, i;
    for (i = 0; i < n; i++) {
        unsigned v;
        assert_int_equal(sscanf(h + 2 * i, "%2x", &v), 1);
        b[i] = (uint8_t)v;
    }
    return n;
}

static void tohex(const uint8_t *b, size_t n, char *out)
{
    size_t i;
    for (i = 0; i < n; i++) {
        sprintf(out + 2 * i, "%02x", b[i]);
    }
    out[2 * n] = '\0';
}

/* Replace {FILE} / {MISSING} in a vector value. */
static void expand(const char *value, char *out, size_t cap)
{
    const char *p;
    if ((p = strstr(value, "{FILE}")) != NULL) {
        snprintf(out, cap, "%.*s%s", (int)(p - value), value, g_file);
    } else if ((p = strstr(value, "{MISSING}")) != NULL) {
        snprintf(out, cap, "%.*s%s", (int)(p - value), value, g_missing);
    } else {
        snprintf(out, cap, "%s", value);
    }
}

static int setup(void **state)
{
    (void)state;
    snprintf(g_file, sizeof g_file, "%s/test_bytes_arg.%ld.bin",
             HEM_TEST_TMPDIR, (long)rand());
    snprintf(g_missing, sizeof g_missing, "%s/test_bytes_arg.missing.bin",
             HEM_TEST_TMPDIR);
    remove(g_missing);
    return 0;
}

static int teardown(void **state)
{
    (void)state;
    remove(g_file);
    return 0;
}

static void test_conformance_vectors(void **state)
{
    (void)state;
    size_t k;
    for (k = 0; k < sizeof VECTORS / sizeof VECTORS[0]; k++) {
        uint8_t content[64], buf[64];
        char arg[600], hex[129];
        size_t len = 99;
        const char *why = NULL;
        hem_bytes_rc rc;
        FILE *err = tmpfile();
        char line[1024];
        size_t got;

        assert_non_null(err);
        if (strstr(VECTORS[k].value, "{FILE}") != NULL) {
            write_file(g_file, content, unhex(VECTORS[k].file, content));
        }
        expand(VECTORS[k].value, arg, sizeof arg);
        rc = hem_bytes_arg(arg, buf, sizeof buf, &len, &why);
        if (strcmp(VECTORS[k].expect, "refused") == 0) {
            assert_true(rc != HEM_BYTES_OK);
            assert_non_null(why);
            assert_int_equal(hem_bytes_option("--info", arg, buf, sizeof buf,
                                              &len, err), 2);
            rewind(err);
            got = fread(line, 1, sizeof line - 1, err);
            line[got] = '\0';
            assert_true(strncmp(line, "error: --info: ", 15) == 0);
            assert_true(got > 0 && line[got - 1] == '\n');
            assert_true(strchr(line, '\n') == line + got - 1);   /* one line */
        } else if (strcmp(VECTORS[k].expect, "absent") == 0) {
            assert_int_equal(rc, HEM_BYTES_OK);
            assert_int_equal((int)len, 0);
            assert_int_equal(hem_bytes_option("--info", arg, buf, sizeof buf,
                                              &len, err), 0);
        } else {
            assert_int_equal(rc, HEM_BYTES_OK);
            tohex(buf, len, hex);
            assert_string_equal(hex, VECTORS[k].expect);
        }
        fclose(err);
    }
    /* NULL is absent as well. */
    {
        uint8_t buf[4];
        size_t len = 7;
        assert_int_equal(hem_bytes_arg(NULL, buf, sizeof buf, &len, NULL),
                         HEM_BYTES_OK);
        assert_int_equal((int)len, 0);
    }
}

/* The unprefixed value: ONE line naming the option and the text: spelling. */
static void test_unprefixed_message(void **state)
{
    (void)state;
    uint8_t buf[16];
    size_t len, got;
    char line[512];
    FILE *err = tmpfile();

    assert_non_null(err);
    assert_int_equal(hem_bytes_option("--aad", "hello", buf, sizeof buf, &len,
                                      err), 2);
    rewind(err);
    got = fread(line, 1, sizeof line - 1, err);
    line[got] = '\0';
    assert_string_equal(line, "error: --aad: no hex:, b64:, file: or text: "
                              "prefix - use text:hello for a literal (see "
                              "hem-tool help)\n");
    fclose(err);

    /* A malformed prefixed value names the form's rule, no text: hint. */
    err = tmpfile();
    assert_non_null(err);
    assert_int_equal(hem_bytes_option("--aad", "hex:abc", buf, sizeof buf, &len,
                                      err), 2);
    rewind(err);
    got = fread(line, 1, sizeof line - 1, err);
    line[got] = '\0';
    assert_non_null(strstr(line, "error: --aad: hex: needs an even number"));
    assert_null(strstr(line, "use text:"));
    fclose(err);
}

/* The limit: cap bytes pass, cap + 1 is refused, for every form. */
static void test_cap(void **state)
{
    (void)state;
    enum { CAP = 8 };
    uint8_t buf[CAP + 4], content[CAP + 1];
    size_t len, i;
    char arg[600];
    const char *why;

    memset(content, 0xA5, sizeof content);

    /* hex: */
    assert_int_equal(hem_bytes_arg("hex:0102030405060708", buf, CAP, &len, &why),
                     HEM_BYTES_OK);
    assert_int_equal((int)len, CAP);
    assert_int_equal(hem_bytes_arg("hex:010203040506070809", buf, CAP, &len,
                                   &why), HEM_BYTES_TOO_LONG);
    /* text: */
    assert_int_equal(hem_bytes_arg("text:abcdefgh", buf, CAP, &len, &why),
                     HEM_BYTES_OK);
    assert_int_equal((int)len, CAP);
    assert_int_equal(hem_bytes_arg("text:abcdefghi", buf, CAP, &len, &why),
                     HEM_BYTES_TOO_LONG);
    /* b64: 6 bytes in 8 chars, 9 in 12 */
    assert_int_equal(hem_bytes_arg("b64:AAECAwQF", buf, 6, &len, &why),
                     HEM_BYTES_OK);
    assert_int_equal((int)len, 6);
    assert_int_equal(hem_bytes_arg("b64:AAECAwQFBg==", buf, 6, &len, &why),
                     HEM_BYTES_TOO_LONG);
    /* file: */
    snprintf(arg, sizeof arg, "file:%s", g_file);
    write_file(g_file, content, CAP);
    memset(buf, 0, sizeof buf);
    assert_int_equal(hem_bytes_arg(arg, buf, CAP, &len, &why), HEM_BYTES_OK);
    assert_int_equal((int)len, CAP);
    for (i = 0; i < CAP; i++) {
        assert_int_equal(buf[i], 0xA5);
    }
    assert_int_equal(buf[CAP], 0);              /* nothing past the cap */
    write_file(g_file, content, CAP + 1);
    assert_int_equal(hem_bytes_arg(arg, buf, CAP, &len, &why),
                     HEM_BYTES_TOO_LONG);
    assert_int_equal(hem_bytes_option("--salt", arg, buf, CAP, &len, NULL), 2);

    /* A missing file: unreadable. */
    snprintf(arg, sizeof arg, "file:%s", g_missing);
    assert_int_equal(hem_bytes_arg(arg, buf, CAP, &len, &why),
                     HEM_BYTES_UNREADABLE);
}

/* The help paragraph names all four forms. */
static void test_help(void **state)
{
    (void)state;
    FILE *f = tmpfile();
    char text[512];
    size_t got;

    assert_non_null(f);
    hem_bytes_help(f);
    rewind(f);
    got = fread(text, 1, sizeof text - 1, f);
    text[got] = '\0';
    assert_non_null(strstr(text, "hex:"));
    assert_non_null(strstr(text, "b64:"));
    assert_non_null(strstr(text, "file:"));
    assert_non_null(strstr(text, "text:"));
    assert_non_null(strstr(text, "refused"));
    fclose(f);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test_setup_teardown(test_conformance_vectors, setup, teardown),
        cmocka_unit_test(test_unprefixed_message),
        cmocka_unit_test_setup_teardown(test_cap, setup, teardown),
        cmocka_unit_test(test_help),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}
