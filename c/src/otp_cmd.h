/*
 * otp_cmd.h — hem-tool `otp code`, `otp verify` and `otp derive`: HOTP /
 * TOTP one-time passwords on a device SHA1 key, and the seed a peer can
 * reproduce.
 *
 * implements: REQ-TOOL-048 (otp code), REQ-TOOL-049 (otp verify: exit 3 no
 *             match, 4 a replay), REQ-TOOL-050 (otp derive)
 *
 * Public SDK API only (ehem_otp_generate, ehem_otp_verify, ehem_key_derive),
 * so the same code drives the real device from main() and the fake
 * transport from the unit tests. Every local check runs before the first
 * request (the firmware check included): a refusal is exit 2 with nothing
 * sent.
 */
#ifndef HEM_OTP_CMD_H
#define HEM_OTP_CMD_H

#include <stdbool.h>
#include <stdio.h>
#include <time.h>

#include "ehem/ehem.h"

/* Exit codes (the tool convention; the common 13 / 14 / 15 / 16 besides).
 * conformance/exit-codes.json "otp verify" lists 3 and 4. */
enum {
    HEM_OTP_OK      = 0,
    HEM_OTP_RUNTIME = 1,   /* login / device failure (a 400 too) */
    HEM_OTP_USAGE   = 2,   /* refused before any request */
    HEM_OTP_VERIFY_EXIT_MISMATCH = 3,  /* otp verify: no match in the window */
    HEM_OTP_VERIFY_EXIT_REPLAY   = 4   /* otp verify: a step <= --last-step */
};

/* otp verify's window when --window is not given (RFC 6238 drift). */
#define HEM_OTP_DEFAULT_WINDOW 1u

/* The largest counter / time / step the device library takes (2^53 - 1). */
#define HEM_OTP_U53_MAX 9007199254740991ULL

typedef struct {
    const char *passphrase;
    bool        mobile;
    const char *kid;        /* the SHA1 key, 32 hex chars */
    /* The raw option strings (NULL = absent), parsed and checked here. */
    const char *counter;    /* --counter N: HOTP */
    const char *time;       /* --time T | now: TOTP at T (else the device clock) */
    const char *period;     /* --period S, 15..300 */
    const char *digits;     /* --digits 6 | 8 */
    /* otp verify only. */
    const char *window;     /* --window W, 0..10 (NULL = 1) */
    const char *last_step;  /* --last-step M: the replay guard */
    const char *in_path;    /* --in FILE: the code (NULL = `in`) */
    FILE       *in;         /* the code's stream (NULL -> stdin) */
    bool        check_firmware; /* REQ-TOOL-031 after the local checks */
    time_t    (*clock)(void);   /* --time now (NULL = the host clock) */
    FILE       *out;        /* NULL -> stdout */
    FILE       *err;        /* NULL -> stderr */
} hem_otp_opts;

/* `hem-tool otp code KID [--counter N | [--time T|now] [--period S]]
 * [--digits 6|8]` (REQ-TOOL-048): the code alone on stdout, what it is for
 * on stderr. */
int hem_otp_code_run(ehem_ctx *ctx, const hem_otp_opts *o);

/* `hem-tool otp verify KID [...] [--window W] [--last-step M] [--in FILE]`
 * (REQ-TOOL-049): the code from stdin / --in (hidden prompt on a terminal),
 * `step: S` on stdout on a match; 3 no match, 4 a replay. */
int hem_otp_verify_run(ehem_ctx *ctx, const hem_otp_opts *o);

typedef struct {
    const char *passphrase;
    bool        mobile;
    const char *kid;        /* the parent: a private ECDH key, or an HMAC SHA2 key */
    const char *label;      /* --label (required) */
    const char *descr;      /* --descr STR (optional) */
    const char *peer_pub;   /* --peer-pub FILE: the peer's raw public key */
    const char *peer_kid;   /* --peer-kid KID2: a stored peer key */
    const char *salt;       /* --salt BYTES, 1..128 (REQ-TOOL-040) */
    bool        check_firmware; /* REQ-TOOL-031 after the local checks */
    FILE       *out;        /* NULL -> stdout */
    FILE       *err;        /* NULL -> stderr */
} hem_otp_derive_opts;

/* `hem-tool otp derive KID --label LABEL [--peer-pub FILE | --peer-kid KID2]
 * [--salt BYTES] [--descr STR]` (REQ-TOOL-050): the new SHA1 key's KID on
 * stdout. */
int hem_otp_derive_run(ehem_ctx *ctx, const hem_otp_derive_opts *o);

/* The off-device recipe of the derived seed (the help page, REQ-TOOL-050). */
void hem_otp_derive_help(FILE *f);

#endif /* HEM_OTP_CMD_H */
