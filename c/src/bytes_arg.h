/*
 * bytes_arg.h — byte-string option values (`BYTES` in the help pages):
 * hex:, b64:, file: or text:, an unprefixed value refused.
 *
 * implements: REQ-TOOL-040
 *
 * The one decoding rule of every option the per-command help documents as
 * taking BYTES (the HPKE info / aad, the KDF salt / info, ...), applied
 * before any network traffic:
 *   hex:H     the bytes of the hex string H (even length, either case, no
 *             separators);
 *   b64:B     standard, padded base64 (RFC 4648 section 4), no blanks;
 *   file:P    the whole file P, binary-safe (read no further than cap + 1);
 *   text:T    the bytes of T as given (also for a literal that itself starts
 *             with a prefix);
 *   anything else non-empty is refused ("use text:<value> for a literal").
 * An empty value, or one that decodes to zero bytes, means the option is
 * absent. The prefixes are lower case. conformance/byte-values.json pins the
 * table (REQ-TOOL-030).
 */
#ifndef HEM_TOOL_BYTES_ARG_H
#define HEM_TOOL_BYTES_ARG_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

typedef enum {
    HEM_BYTES_OK = 0,          /* decoded; *len 0 = the option is absent */
    HEM_BYTES_BAD,             /* no prefix, or a malformed hex: / b64: value */
    HEM_BYTES_TOO_LONG,        /* decodes to more than `cap` bytes */
    HEM_BYTES_UNREADABLE       /* file: cannot be opened or read */
} hem_bytes_rc;

/*
 * Decode `arg` (NULL = absent) into buf[0 .. cap). On HEM_BYTES_OK *len is
 * the decoded length (0 = absent). On a failure *why (when non-NULL) points
 * at a static one-line reason; buf may hold a partial decode, which the
 * caller wipes when the value can be sensitive.
 */
hem_bytes_rc hem_bytes_arg(const char *arg, uint8_t *buf, size_t cap,
                           size_t *len, const char **why);

/*
 * The CLI form: decode `arg` for option `opt` (e.g. "--info"). Returns 0, or
 * 2 (the usage exit) after ONE line on `err` (NULL -> stderr) naming the
 * option - for an unprefixed value it names the `text:` spelling of it.
 */
int hem_bytes_option(const char *opt, const char *arg, uint8_t *buf,
                     size_t cap, size_t *len, FILE *err);

/*
 * Strict standard base64 (RFC 4648 section 4: padded, the standard alphabet,
 * no blanks) of the n characters at s into buf[0 .. cap) - the b64: rule,
 * also used for the HPKE envelope (REQ-TOOL-043) and the X-Wing ciphertext.
 * Returns 0 with *len the decoded length, or -1 (malformed, or longer than
 * cap).
 */
int hem_b64_decode_strict(const char *s, size_t n, uint8_t *buf, size_t cap,
                          size_t *len);

/* The rule as a help paragraph (a registry `more` callback, REQ-TOOL-020). */
void hem_bytes_help(FILE *f);

#endif /* HEM_TOOL_BYTES_ARG_H */
