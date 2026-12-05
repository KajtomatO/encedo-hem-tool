/*
 * cmd_io.h — the binary inputs and the non-secret output files of the crypto
 * commands (hpke, xwing, kdf): read a whole file or stdin with a cap, check an
 * output path before any request, write an output file.
 *
 * implements: REQ-TOOL-041 / REQ-TOOL-042 / REQ-TOOL-046 (messages,
 *             envelopes and ciphertexts come from --in FILE or stdin, never
 *             from the command line; binary-safe), REQ-TOOL-041 /
 *             REQ-TOOL-045 (a non-secret output file is checked before any
 *             request and overwritten)
 *
 * Secret outputs are NOT written here: those go through secret_out.h
 * (REQ-TOOL-038, new file only).
 */
#ifndef HEM_TOOL_CMD_IO_H
#define HEM_TOOL_CMD_IO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

/*
 * Read everything from the file `path` (opened "rb"), or from `in` when
 * `path` is NULL (NULL -> stdin; switched to binary mode on Windows), into
 * buf[0 .. cap). Reads no further than one byte past `cap`: *over is set
 * when more input follows. Returns 0 with *len the bytes read, or -1 when
 * the file cannot be opened or read (nothing printed).
 */
int hem_io_read_all(const char *path, FILE *in, uint8_t *buf, size_t cap,
                    size_t *len, bool *over);

/*
 * Before any request: can a NON-secret output file be written at `path`?
 * Returns 0, or 2 (the usage exit) after one line on `err` naming `opt` and
 * the path. The check never truncates an existing file; a file it had to
 * create to find out is removed again.
 */
int hem_io_out_check(const char *opt, const char *path, FILE *err);

/* True when two output options name one file: the same string, or (POSIX)
 * two names of one existing file. The commands refuse that with exit 2
 * before any request (REQ-TOOL-038 / 041 / 045): the second write would
 * replace the first. */
bool hem_io_same_path(const char *a, const char *b);

/*
 * Write buf[0 .. n) to `path` ("wb": created or overwritten). Returns 0, or
 * 1 after one line on `err` naming `opt` and the path.
 */
int hem_io_write_file(const char *opt, const char *path, const uint8_t *buf,
                      size_t n, FILE *err);

/*
 * The local checks of an X-Wing pair (REQ-TOOL-041 / 042 / 044 / 045 / 046):
 * `kid2` (--x25519-kid) needs `kid`, both are 32 hex chars, and they differ
 * ignoring case (an X-Wing pair is two keys). `kid2_required`: --x25519-kid
 * must be given (the xwing commands). Returns 0, or 2 after one line on
 * `err` naming `cmd`.
 */
int hem_tool_kid_pair_check(const char *cmd, const char *kid,
                            const char *kid2, bool kid2_required, FILE *err);

#endif /* HEM_TOOL_CMD_IO_H */
