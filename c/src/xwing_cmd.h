/*
 * xwing_cmd.h — hem-tool `xwing pub` / `xwing encaps` / `xwing decaps`: the
 * X-Wing hybrid KEM (ML-KEM-768 + X25519) on a pair of device keys.
 *
 * implements: REQ-TOOL-044 (xwing pub: pk_M || pk_X, 1216 bytes, one
 *             acquisition for both keys),
 *             REQ-TOOL-045 (xwing encaps: `ct:` / `ss:` lines or files; the
 *             shared secret a secret output),
 *             REQ-TOOL-046 (xwing decaps: the ciphertext raw or base64 from
 *             --in / stdin; the shared secret a secret output)
 *
 * X-Wing has no key type in the device: an X-Wing key is the MLKEM768 key
 * KID plus the CURVE25519 key --x25519-kid KID2. Public SDK API only.
 */
#ifndef HEM_XWING_CMD_H
#define HEM_XWING_CMD_H

#include <stdbool.h>
#include <stdio.h>

#include "ehem/ehem.h"

/* Exit codes (the tool convention; the common 13 / 14 / 15 / 16 besides). */
enum {
    HEM_XWING_OK      = 0,
    HEM_XWING_RUNTIME = 1,   /* login / device failure (a 400 too) */
    HEM_XWING_USAGE   = 2    /* refused before any request */
};

/* Output encodings of a value on stdout. */
typedef enum {
    HEM_XWING_OUT_B64 = 0,   /* padded base64 + newline (default) */
    HEM_XWING_OUT_HEX,       /* lowercase hex + newline */
    HEM_XWING_OUT_RAW        /* the bytes alone */
} hem_xwing_format;

typedef struct {
    const char      *passphrase;
    bool             mobile;
    const char      *kid;         /* the MLKEM768 key */
    const char      *x25519_kid;  /* --x25519-kid: the CURVE25519 key */
    bool             hex;         /* --hex */
    bool             raw;         /* --raw (pub, decaps) */
    const char      *in_path;     /* decaps: --in FILE (NULL = o->in) */
    const char      *out_path;    /* decaps: --out FILE (a NEW file) */
    const char      *ct_out;      /* encaps: --ct-out FILE (overwrites) */
    const char      *ss_out;      /* encaps: --ss-out FILE (a NEW file) */
    bool             check_firmware; /* REQ-TOOL-031 after the local checks */
    FILE            *out;         /* NULL -> stdout */
    FILE            *err;         /* NULL -> stderr */
    FILE            *in;          /* decaps input without in_path */
} hem_xwing_opts;

/* `hem-tool xwing pub KID --x25519-kid KID2 [--hex | --raw]` (REQ-TOOL-044). */
int hem_xwing_pub_run(ehem_ctx *ctx, const hem_xwing_opts *o);

/* `hem-tool xwing encaps KID --x25519-kid KID2 [--ct-out F] [--ss-out F]
 * [--hex]` (REQ-TOOL-045). */
int hem_xwing_encaps_run(ehem_ctx *ctx, const hem_xwing_opts *o);

/* `hem-tool xwing decaps KID --x25519-kid KID2 [--in F] [--out F | --hex |
 * --raw]` (REQ-TOOL-046). */
int hem_xwing_decaps_run(ehem_ctx *ctx, const hem_xwing_opts *o);

#endif /* HEM_XWING_CMD_H */
