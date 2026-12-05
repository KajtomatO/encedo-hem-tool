/*
 * attest_cmd.h - hem-tool `attest show` / `attest token`: the device's
 * attestation material and genuine token, and a signed attestation token
 * (device, login, optionally a key with a proof of possession) - printed,
 * NOT verified.
 *
 * implements: REQ-TOOL-064 (attest show: the labeled lines, the nonce
 *             binding the SDK checks, the UNVERIFIED note on every run),
 *             REQ-TOOL-065 (attest token: --aud / --nonce / KID / --metadata
 *             / --pop, the host-drawn nonce printed, the decoded JSON as
 *             7-bit ASCII, the UNVERIFIED note on every run)
 *
 * The SDK verifies no attestation signature (system.h: "verification
 * helpers are a backlog item") and hem-tool uses the public SDK API only, so
 * neither does hem-tool: every run says so on stderr. Every local check runs
 * before the first request (the firmware check included): a refusal is exit
 * 2 with nothing sent.
 */
#ifndef HEM_ATTEST_CMD_H
#define HEM_ATTEST_CMD_H

#include <stdbool.h>
#include <stdio.h>

#include "ehem/ehem.h"

/* Exit codes (the tool convention; the common 13 / 14 / 15 / 16 besides).
 * conformance/exit-codes.json: no codes of their own. */
enum {
    HEM_ATTEST_OK      = 0,
    HEM_ATTEST_RUNTIME = 1,   /* login / device / protocol failure */
    HEM_ATTEST_USAGE   = 2    /* refused before any request */
};

typedef struct {
    const char *passphrase;
    bool        mobile;
    const char *nonce;        /* --nonce BYTES (REQ-TOOL-040), 32..64 bytes;
                               * token: NULL -> 32 bytes of the host's OS
                               * random generator, printed */
    const char *aud;          /* token: --aud AUD (required) */
    const char *kid;          /* token: the optional KID */
    bool        metadata;     /* token: --metadata (needs KID) */
    const char *pop;          /* token: --pop signature|ecdh|kem|hpke */
    const char *pop_arg_path; /* token: --pop-arg FILE */
    bool        check_firmware; /* REQ-TOOL-031 after the local checks */
    FILE       *out;          /* NULL -> stdout */
    FILE       *err;          /* NULL -> stderr */
} hem_attest_opts;

/* `hem-tool attest show [--nonce BYTES]` (REQ-TOOL-064). */
int hem_attest_show_run(ehem_ctx *ctx, const hem_attest_opts *o);

/* `hem-tool attest token [KID [--metadata] [--pop METHOD [--pop-arg FILE]]]
 * --aud AUD [--nonce BYTES]` (REQ-TOOL-065). */
int hem_attest_token_run(ehem_ctx *ctx, const hem_attest_opts *o);

/*
 * Write the n bytes at s on f as 7-bit ASCII (REQ-TOOL-029): printable ASCII
 * as is; a UTF-8 sequence as \uXXXX (a surrogate pair above U+FFFF); a tab,
 * CR or LF as one space (JSON whitespace; the value stays on one line);
 * another control byte as \u00XX; a byte that starts no valid UTF-8
 * sequence as \ufffd.
 */
void hem_attest_print_ascii(FILE *f, const char *s, size_t n);

/* What a verifier checks, as help paragraphs (registry `more` callbacks). */
void hem_attest_show_help(FILE *f);
void hem_attest_token_help(FILE *f);

#endif /* HEM_ATTEST_CMD_H */
