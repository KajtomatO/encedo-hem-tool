/*
 * cmd_io.c — binary inputs and non-secret output files of the crypto
 * commands (see cmd_io.h).
 *
 * implements: REQ-TOOL-041, REQ-TOOL-042, REQ-TOOL-045, REQ-TOOL-046
 */
#define _POSIX_C_SOURCE 200809L   /* lstat under -std=c99 */

#include "cmd_io.h"

#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>

#include "keys.h"   /* hem_tool_kid_ok */

#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#endif

static FILE *or_stderr(FILE *f) { return (f != NULL) ? f : stderr; }

int hem_io_read_all(const char *path, FILE *in, uint8_t *buf, size_t cap,
                    size_t *len, bool *over)
{
    FILE *f;
    size_t n = 0;
    int c, failed;

    *len = 0;
    *over = false;
    if (path != NULL) {
        f = fopen(path, "rb");
        if (f == NULL) {
            return -1;
        }
    } else {
        f = (in != NULL) ? in : stdin;
#ifdef _WIN32
        _setmode(_fileno(f), _O_BINARY);
#endif
    }
    while (n < cap) {
        size_t got = fread(buf + n, 1, cap - n, f);
        if (got == 0) {
            break;
        }
        n += got;
    }
    failed = ferror(f);
    if (!failed && n == cap) {
        /* One byte past the cap tells "too long" - read no further. */
        c = fgetc(f);
        if (c != EOF) {
            *over = true;
        }
        failed = ferror(f);
    }
    if (path != NULL) {
        fclose(f);
    }
    if (failed) {
        return -1;
    }
    *len = n;
    return 0;
}

int hem_io_out_check(const char *opt, const char *path, FILE *err)
{
    FILE *f;
    struct stat st;

    if (path == NULL || path[0] == '\0') {
        fprintf(or_stderr(err), "error: %s needs a file name\n", opt);
        return 2;
    }
    if (stat(path, &st) == 0) {
        /* It exists (a symbolic link: its target exists): append mode tests
         * the write permission without truncating it. */
        f = fopen(path, "ab");
        if (f == NULL) {
            fprintf(or_stderr(err), "error: %s %s: the file cannot be "
                                    "written\n", opt, path);
            return 2;
        }
        fclose(f);
        return 0;
    }
#ifndef _WIN32
    {
        /* A dangling symbolic link: creating "the file" would create the
         * link's target somewhere else, and the probe's remove() would
         * delete the link. Refused, nothing touched. */
        struct stat lst;
        if (lstat(path, &lst) == 0) {
            fprintf(or_stderr(err), "error: %s %s: a symbolic link to a "
                                    "missing file - name the file itself\n",
                    opt, path);
            return 2;
        }
    }
#endif
    /* Nothing there: create it to test the directory, then remove it. */
    f = fopen(path, "wb");
    if (f == NULL) {
        fprintf(or_stderr(err), "error: %s %s: the file cannot be created\n",
                opt, path);
        return 2;
    }
    fclose(f);
    (void)remove(path);
    return 0;
}

bool hem_io_same_path(const char *a, const char *b)
{
    struct stat sa, sb;

    if (a == NULL || b == NULL) {
        return false;
    }
    if (strcmp(a, b) == 0) {
        return true;
    }
#ifndef _WIN32
    /* Two spellings of one existing file. */
    if (stat(a, &sa) == 0 && stat(b, &sb) == 0) {
        return sa.st_dev == sb.st_dev && sa.st_ino == sb.st_ino;
    }
#else
    (void)sa;
    (void)sb;
#endif
    return false;
}

int hem_io_write_file(const char *opt, const char *path, const uint8_t *buf,
                      size_t n, FILE *err)
{
    FILE *f = fopen(path, "wb");
    int bad;

    if (f == NULL) {
        fprintf(or_stderr(err), "error: %s %s: the file cannot be created\n",
                opt, path);
        return 1;
    }
    bad = (n > 0 && fwrite(buf, 1, n, f) != n);
    bad |= (fclose(f) != 0);
    if (bad) {
        fprintf(or_stderr(err), "error: %s %s: the write failed\n", opt, path);
        return 1;
    }
    return 0;
}

int hem_tool_kid_pair_check(const char *cmd, const char *kid,
                            const char *kid2, bool kid2_required, FILE *err_in)
{
    FILE *err = or_stderr(err_in);
    size_t i;
    int same = 1;

    if (kid == NULL || !hem_tool_kid_ok(kid) || strlen(kid) != 32) {
        fprintf(err, "error: '%s' needs a key id KID (exactly 32 hex chars)\n",
                cmd);
        return 2;
    }
    if (kid2 == NULL) {
        if (kid2_required) {
            fprintf(err, "error: '%s' needs --x25519-kid KID2 - the CURVE25519 "
                         "key of the X-Wing pair (KID is the MLKEM768 key)\n",
                    cmd);
            return 2;
        }
        return 0;
    }
    if (!hem_tool_kid_ok(kid2) || strlen(kid2) != 32) {
        fprintf(err, "error: --x25519-kid needs a key id (exactly 32 hex "
                     "chars)\n");
        return 2;
    }
    for (i = 0; i < 32; i++) {
        char a = kid[i], b = kid2[i];
        if (a >= 'A' && a <= 'F') {
            a = (char)(a - 'A' + 'a');
        }
        if (b >= 'A' && b <= 'F') {
            b = (char)(b - 'A' + 'a');
        }
        same &= (a == b);
    }
    if (same) {
        fprintf(err, "error: KID and --x25519-kid name the same key - an "
                     "X-Wing pair is an MLKEM768 key and a CURVE25519 key\n");
        return 2;
    }
    return 0;
}
