/*
 * kdf_cmd.h — hem-tool `kdf KID`: derive key material from a device HMAC key
 * (HKDF or NIST SP 800-108 counter mode).
 *
 * implements: REQ-TOOL-047 (the derivation, its local checks and the derived
 *             bytes as a secret output, REQ-TOOL-038)
 *
 * Public SDK API only (ehem_kdf).
 */
#ifndef HEM_KDF_CMD_H
#define HEM_KDF_CMD_H

#include <stdbool.h>
#include <stdio.h>

#include "ehem/ehem.h"

/* Exit codes (the tool convention; the common 13 / 14 / 15 / 16 besides). */
enum {
    HEM_KDF_OK      = 0,
    HEM_KDF_RUNTIME = 1,   /* login / device failure (a 400 too) */
    HEM_KDF_USAGE   = 2    /* refused before any request */
};

/* The output length when --len is not given. */
#define HEM_KDF_DEFAULT_LEN 32

typedef struct {
    const char *passphrase;
    bool        mobile;
    const char *kid;        /* an HMAC SHA2-256 / -384 / -512 key */
    const char *alg;        /* --alg: "HKDF" (NULL = HKDF) or "SP800-108" */
    const char *len;        /* --len N, 16..128 (NULL = 32) */
    const char *salt;       /* --salt BYTES (HKDF only, REQ-TOOL-040) */
    const char *info;       /* --info BYTES */
    const char *out_path;   /* --out FILE: a NEW file (REQ-TOOL-038) */
    bool        hex;        /* --hex */
    bool        raw;        /* --raw */
    bool        check_firmware; /* REQ-TOOL-031 after the local checks */
    FILE       *out;        /* NULL -> stdout */
    FILE       *err;        /* NULL -> stderr */
} hem_kdf_opts;

/* `hem-tool kdf KID [--alg A] [--len N] [--salt B] [--info B] [--out F |
 * --hex | --raw]` (REQ-TOOL-047). */
int hem_kdf_run(ehem_ctx *ctx, const hem_kdf_opts *o);

#endif /* HEM_KDF_CMD_H */
