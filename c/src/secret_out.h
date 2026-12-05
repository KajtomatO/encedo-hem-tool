/*
 * secret_out.h — secret outputs: the one place hem-tool writes key material
 * that left the device (an HPKE plaintext, a KEM shared secret, KDF output),
 * and the one wipe helper for every buffer that held a secret.
 *
 * implements: REQ-TOOL-038
 *
 * The rule: a secret goes to stdout or to a file the run creates as a NEW
 * file with owner-only permissions - an existing path (a symbolic link
 * included) is the usage exit 2, checked before any request
 * (hem_secret_path_check) and again by the exclusive creation, which closes
 * the race; a failed or short write removes the file (exit 1). On stdout
 * that is a terminal one warning line comes first. Every buffer of the tool
 * that held the secret is overwritten with hem_tool_wipe() before release.
 */
#ifndef HEM_TOOL_SECRET_OUT_H
#define HEM_TOOL_SECRET_OUT_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

/* Overwrite n bytes at p with zeros in a way the compiler cannot drop (the
 * ONE wipe helper of the tool sources). NULL / 0 is a no-op. */
void hem_tool_wipe(void *p, size_t n);

/* How a secret is printed on stdout. */
typedef enum {
    HEM_SECRET_RAW = 0,   /* the bytes as they are (binary mode on Windows) */
    HEM_SECRET_HEX,       /* lowercase hex + newline */
    HEM_SECRET_B64        /* padded base64 + newline */
} hem_secret_enc;

/*
 * Before any request: 0 when `path` names nothing yet; 2 (one line on `err`
 * naming `opt` and the path: "new file only") when anything exists there - a
 * file, a directory, or a symbolic link, also a dangling one.
 */
int hem_secret_path_check(const char *opt, const char *path, FILE *err);

/*
 * Write `buf` to a NEW file `path`: exclusive creation (POSIX O_CREAT |
 * O_EXCL | O_NOFOLLOW, mode 0600 set with fchmod whatever the umask;
 * Windows _O_CREAT | _O_EXCL, the directory's ACL). Returns 0; 2 when the
 * path exists by now (the race the pre-check cannot close); 1 when the
 * creation or a write fails - a created file is removed. One line on `err`
 * for every failure; the secret itself is never printed.
 */
int hem_secret_write_file(const char *opt, const char *path,
                          const uint8_t *buf, size_t n, FILE *err);

/*
 * Write `buf` on `out` in `enc`. When `out` is a terminal, ONE line comes
 * first on `err`: "warning: <what> is secret key material and is printed on
 * this terminal - use <opt> FILE". Returns 0, or 1 when the write fails.
 */
int hem_secret_write_stdout(FILE *out, FILE *err, const char *what,
                            const char *opt, const uint8_t *buf, size_t n,
                            hem_secret_enc enc);

/*
 * hem_secret_write_stdout() with `label` (e.g. "ss: ") written before the
 * value on the same line (xwing encaps, REQ-TOOL-045); NULL = none.
 */
int hem_secret_write_labeled(FILE *out, FILE *err, const char *what,
                             const char *opt, const char *label,
                             const uint8_t *buf, size_t n, hem_secret_enc enc);

/*
 * Test seams (unit tests only; NULL restores the default): the terminal
 * test, and the raw write the file writer uses (returns the bytes written,
 * or -1).
 */
void hem_secret_set_tty_hook(int (*is_tty)(FILE *f));
void hem_secret_set_write_hook(long (*write_fn)(int fd, const void *buf,
                                                size_t n));

#endif /* HEM_TOOL_SECRET_OUT_H */
