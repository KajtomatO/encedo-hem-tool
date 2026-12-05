/*
 * secret_out.c — secret outputs and the shared wipe helper (see
 * secret_out.h).
 *
 * implements: REQ-TOOL-038
 */
#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L   /* O_NOFOLLOW, fchmod, lstat under -std=c99 */
#endif

#include "secret_out.h"

#include <errno.h>
#include <string.h>

#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#include <sys/stat.h>
#include <sys/types.h>
#else
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#endif

#include "keys.h"   /* hem_tool_fprint_hex / hem_tool_fprint_b64 */

static FILE *or_stderr(FILE *f) { return (f != NULL) ? f : stderr; }

void hem_tool_wipe(void *p, size_t n)
{
    volatile unsigned char *v = (volatile unsigned char *)p;
    if (p == NULL) {
        return;
    }
    while (n--) {
        *v++ = 0;
    }
}

/* --- seams ----------------------------------------------------------------- */

static int default_is_tty(FILE *f)
{
#ifdef _WIN32
    return _isatty(_fileno(f));
#else
    return isatty(fileno(f));
#endif
}

static long default_write(int fd, const void *buf, size_t n)
{
#ifdef _WIN32
    return (long)_write(fd, buf, (unsigned)n);
#else
    return (long)write(fd, buf, n);
#endif
}

static int (*g_is_tty)(FILE *f) = default_is_tty;
static long (*g_write)(int fd, const void *buf, size_t n) = default_write;

void hem_secret_set_tty_hook(int (*is_tty)(FILE *f))
{
    g_is_tty = (is_tty != NULL) ? is_tty : default_is_tty;
}

void hem_secret_set_write_hook(long (*write_fn)(int fd, const void *buf,
                                                size_t n))
{
    g_write = (write_fn != NULL) ? write_fn : default_write;
}

/* --- the file -------------------------------------------------------------- */

static int path_exists(const char *path)
{
#ifdef _WIN32
    struct _stat st;
    return _stat(path, &st) == 0;
#else
    struct stat st;
    return lstat(path, &st) == 0;   /* a dangling symbolic link exists too */
#endif
}

int hem_secret_path_check(const char *opt, const char *path, FILE *err)
{
    if (path == NULL || path[0] == '\0') {
        fprintf(or_stderr(err), "error: %s needs a file name\n", opt);
        return 2;
    }
    if (path_exists(path)) {
        fprintf(or_stderr(err), "error: %s %s: the file exists - a secret "
                                "output goes to a new file only\n", opt, path);
        return 2;
    }
    return 0;
}

int hem_secret_write_file(const char *opt, const char *path,
                          const uint8_t *buf, size_t n, FILE *err_in)
{
    FILE *err = or_stderr(err_in);
    size_t done = 0;
    int fd;

    if (path == NULL || path[0] == '\0') {
        fprintf(err, "error: %s needs a file name\n", opt);
        return 2;
    }
#ifdef _WIN32
    fd = _open(path, _O_WRONLY | _O_CREAT | _O_EXCL | _O_BINARY,
               _S_IREAD | _S_IWRITE);
#else
    fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
#endif
    if (fd < 0) {
        if (errno == EEXIST) {
            fprintf(err, "error: %s %s: the file exists - a secret output "
                         "goes to a new file only\n", opt, path);
            return 2;
        }
        fprintf(err, "error: %s %s: cannot create the file (%s)\n", opt, path,
                strerror(errno));
        return 1;
    }
#ifndef _WIN32
    /* Owner-only whatever the umask (open's mode is masked by it). */
    if (fchmod(fd, 0600) != 0) {
        fprintf(err, "error: %s %s: cannot restrict the file to its owner "
                     "(%s)\n", opt, path, strerror(errno));
        close(fd);
        unlink(path);
        return 1;
    }
#endif
    while (done < n) {
        long w = g_write(fd, buf + done, n - done);
        if (w <= 0) {
            break;
        }
        done += (size_t)w;
    }
#ifdef _WIN32
    if (_close(fd) != 0 && done == n) {
        done = n + 1;   /* a failed close is a failed write */
    }
#else
    if (close(fd) != 0 && done == n) {
        done = n + 1;
    }
#endif
    if (done != n) {
        fprintf(err, "error: %s %s: the write failed - the file was "
                     "removed\n", opt, path);
#ifdef _WIN32
        _unlink(path);
#else
        unlink(path);
#endif
        return 1;
    }
    return 0;
}

/* --- stdout ---------------------------------------------------------------- */

int hem_secret_write_stdout(FILE *out, FILE *err, const char *what,
                            const char *opt, const uint8_t *buf, size_t n,
                            hem_secret_enc enc)
{
    return hem_secret_write_labeled(out, err, what, opt, NULL, buf, n, enc);
}

int hem_secret_write_labeled(FILE *out, FILE *err, const char *what,
                             const char *opt, const char *label,
                             const uint8_t *buf, size_t n, hem_secret_enc enc)
{
    if (out == NULL) {
        out = stdout;
    }
    if (g_is_tty(out)) {
        fprintf(or_stderr(err), "warning: %s is secret key material and is "
                                "printed on this terminal - use %s FILE\n",
                what, opt);
    }
    if (label != NULL) {
        fputs(label, out);
    }
    switch (enc) {
    case HEM_SECRET_RAW:
#ifdef _WIN32
        _setmode(_fileno(out), _O_BINARY);
#endif
        if (n > 0 && fwrite(buf, 1, n, out) != n) {
            return 1;
        }
        break;
    case HEM_SECRET_HEX:
        hem_tool_fprint_hex(out, buf, n);
        fputc('\n', out);
        break;
    default:
        hem_tool_fprint_b64(out, buf, n);
        fputc('\n', out);
        break;
    }
    return (fflush(out) == 0 && !ferror(out)) ? 0 : 1;
}
