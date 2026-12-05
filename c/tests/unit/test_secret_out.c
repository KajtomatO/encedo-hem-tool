/*
 * test_secret_out.c — secret outputs and the wipe helper (secret_out.c),
 * offline.
 *
 * verifies: REQ-TOOL-038 (an existing path - a file, or a symbolic link,
 *           also a dangling one - is the usage exit 2 before any I/O, and
 *           again at the exclusive creation; the new file is mode 0600
 *           whatever the umask; a failed write removes the file, exit 1; on
 *           a terminal ONE warning line comes first, none otherwise; the
 *           secret bytes never reach stderr; hem_tool_wipe zeroes)
 */
#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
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

#include "secret_out.h"

static const uint8_t SECRET[8] = { 0x53, 0x45, 0x43, 0x52, 0x45, 0x54, 0x21, 0x7e };
#define SECRET_TEXT "SECRET!~"
#define SECRET_HEX  "53454352455421" "7e"

static const char *const PATH = "test_secret_out.bin";
static const char *const LINK = "test_secret_out.link";

static char *slurp(FILE *f)
{
    static char buf[4096];
    size_t n;
    rewind(f);
    n = fread(buf, 1, sizeof buf - 1, f);
    buf[n] = '\0';
    return buf;
}

static size_t file_size(const char *path)
{
    FILE *f = fopen(path, "rb");
    long n;
    if (f == NULL) {
        return (size_t)-1;
    }
    fseek(f, 0, SEEK_END);
    n = ftell(f);
    fclose(f);
    return (size_t)n;
}

static int exists(const char *path)
{
    FILE *f = fopen(path, "rb");
    if (f != NULL) {
        fclose(f);
        return 1;
    }
    return 0;
}

static int cleanup(void **state)
{
    (void)state;
    remove(PATH);
    remove(LINK);
    hem_secret_set_tty_hook(NULL);
    hem_secret_set_write_hook(NULL);
    return 0;
}

static void test_new_file(void **state)
{
    (void)state;
    FILE *err = tmpfile();
    FILE *f;
    uint8_t back[sizeof SECRET];

    assert_non_null(err);
    cleanup(NULL);
    assert_int_equal(hem_secret_path_check("--out", PATH, err), 0);
#ifndef _WIN32
    {
        mode_t old = umask(0);                 /* 0600 whatever the umask */
        assert_int_equal(hem_secret_write_file("--out", PATH, SECRET,
                                               sizeof SECRET, err), 0);
        umask(old);
        struct stat st;
        assert_int_equal(stat(PATH, &st), 0);
        assert_int_equal((int)(st.st_mode & 0777), 0600);
    }
#else
    assert_int_equal(hem_secret_write_file("--out", PATH, SECRET,
                                           sizeof SECRET, err), 0);
#endif
    f = fopen(PATH, "rb");
    assert_non_null(f);
    assert_int_equal(fread(back, 1, sizeof back, f), sizeof back);
    fclose(f);
    assert_memory_equal(back, SECRET, sizeof SECRET);
    assert_string_equal(slurp(err), "");
    fclose(err);
    cleanup(NULL);
}

static void test_existing_path_refused(void **state)
{
    (void)state;
    FILE *err = tmpfile();
    FILE *f;
    char *t;

    assert_non_null(err);
    cleanup(NULL);
    f = fopen(PATH, "wb");
    assert_non_null(f);
    fputs("keep", f);
    fclose(f);

    /* the pre-check */
    assert_int_equal(hem_secret_path_check("--out", PATH, err), 2);
    t = slurp(err);
    assert_non_null(strstr(t, "error: --out test_secret_out.bin: the file exists"));
    assert_non_null(strstr(t, "new file only"));
    /* the exclusive creation (the race) - the file is untouched */
    fclose(err);
    err = tmpfile();
    assert_int_equal(hem_secret_write_file("--out", PATH, SECRET, sizeof SECRET,
                                           err), 2);
    assert_int_equal((int)file_size(PATH), 4);
    t = slurp(err);
    assert_non_null(strstr(t, "new file only"));
    assert_null(strstr(t, SECRET_TEXT));
    assert_null(strstr(t, SECRET_HEX));

    /* no name */
    assert_int_equal(hem_secret_path_check("--out", "", err), 2);
    assert_int_equal(hem_secret_path_check("--out", NULL, err), 2);
    fclose(err);
    cleanup(NULL);
}

#ifndef _WIN32
static void test_symlink_refused(void **state)
{
    (void)state;
    FILE *err = tmpfile();

    assert_non_null(err);
    cleanup(NULL);
    /* a dangling link: the target does not exist */
    assert_int_equal(symlink(PATH, LINK), 0);
    assert_int_equal(hem_secret_path_check("--out", LINK, err), 2);
    assert_int_equal(hem_secret_write_file("--out", LINK, SECRET, sizeof SECRET,
                                           err), 2);
    assert_false(exists(PATH));            /* nothing written through it */
    assert_null(strstr(slurp(err), SECRET_TEXT));
    fclose(err);
    cleanup(NULL);
}
#endif

static long short_write(int fd, const void *buf, size_t n)
{
    (void)fd; (void)buf; (void)n;
    return -1;
}

static void test_failed_write_removes(void **state)
{
    (void)state;
    FILE *err = tmpfile();
    char *t;

    assert_non_null(err);
    cleanup(NULL);
    hem_secret_set_write_hook(short_write);
    assert_int_equal(hem_secret_write_file("--out", PATH, SECRET, sizeof SECRET,
                                           err), 1);
    hem_secret_set_write_hook(NULL);
    assert_false(exists(PATH));
    t = slurp(err);
    assert_non_null(strstr(t, "the write failed - the file was removed"));
    assert_null(strstr(t, SECRET_TEXT));
    assert_null(strstr(t, SECRET_HEX));
    fclose(err);
    cleanup(NULL);
}

static int tty_yes(FILE *f) { (void)f; return 1; }
static int tty_no(FILE *f)  { (void)f; return 0; }

static void test_stdout(void **state)
{
    (void)state;
    FILE *out = tmpfile();
    FILE *err = tmpfile();
    char *t;
    const char *first;

    assert_non_null(out);
    assert_non_null(err);

    /* a terminal: ONE warning line first, the secret on out only */
    hem_secret_set_tty_hook(tty_yes);
    assert_int_equal(hem_secret_write_stdout(out, err, "the shared secret",
                                             "--out", SECRET, sizeof SECRET,
                                             HEM_SECRET_HEX), 0);
    t = slurp(err);
    assert_string_equal(t, "warning: the shared secret is secret key material "
                           "and is printed on this terminal - use --out FILE\n");
    first = strstr(t, "warning:");
    assert_null(strstr(first + 1, "warning:"));
    assert_string_equal(slurp(out), SECRET_HEX "\n");

    /* not a terminal: no warning */
    fclose(out); fclose(err);
    out = tmpfile(); err = tmpfile();
    hem_secret_set_tty_hook(tty_no);
    assert_int_equal(hem_secret_write_stdout(out, err, "the plaintext", "--out",
                                             SECRET, sizeof SECRET,
                                             HEM_SECRET_RAW), 0);
    assert_string_equal(slurp(err), "");
    assert_string_equal(slurp(out), SECRET_TEXT);

    /* base64 */
    fclose(out);
    out = tmpfile();
    assert_int_equal(hem_secret_write_stdout(out, err, "the output", "--out",
                                             SECRET, sizeof SECRET,
                                             HEM_SECRET_B64), 0);
    assert_string_equal(slurp(out), "U0VDUkVUIX4=\n");
    assert_string_equal(slurp(err), "");
    fclose(out); fclose(err);
    hem_secret_set_tty_hook(NULL);
}

static void test_wipe(void **state)
{
    (void)state;
    uint8_t b[16];
    size_t i;
    memset(b, 0xFF, sizeof b);
    hem_tool_wipe(b, sizeof b);
    for (i = 0; i < sizeof b; i++) {
        assert_int_equal(b[i], 0);
    }
    hem_tool_wipe(NULL, 5);    /* no-op */
    hem_tool_wipe(b, 0);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test_teardown(test_new_file, cleanup),
        cmocka_unit_test_teardown(test_existing_path_refused, cleanup),
#ifndef _WIN32
        cmocka_unit_test_teardown(test_symlink_refused, cleanup),
#endif
        cmocka_unit_test_teardown(test_failed_write_removes, cleanup),
        cmocka_unit_test_teardown(test_stdout, cleanup),
        cmocka_unit_test(test_wipe),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}
