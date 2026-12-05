/*
 * verify_cmd.h — hem-tool `verify KID`: have the device check a signature
 * (ECDSA in the DER or raw form `sign` prints, EdDSA, ML-DSA) with one of
 * its keys - a key pair or an imported public key.
 *
 * implements: REQ-TOOL-055 (the verification, its local checks, the DER to
 *             r || s conversion by the key's curve size, the verdict in the
 *             exit code)
 *
 * Public SDK API only (ehem_key_get, ehem_key_type_parse, ehem_verify,
 * ehem_mldsa_verify), so the same code drives the real device from main()
 * and the fake transport from the unit tests. Every local check runs before
 * the first request (the firmware check included): a refusal is exit 2
 * with nothing sent.
 */
#ifndef HEM_VERIFY_CMD_H
#define HEM_VERIFY_CMD_H

#include <stdbool.h>
#include <stdio.h>

#include "ehem/ehem.h"

/* Exit codes (the tool convention; the common 13 / 14 / 15 / 16 besides).
 * conformance/exit-codes.json "verify" lists 3. */
enum {
    HEM_VERIFY_OK        = 0,  /* the device says: valid */
    HEM_VERIFY_RUNTIME   = 1,  /* login / device failure (a 400 too) */
    HEM_VERIFY_USAGE     = 2,  /* refused before the verify request */
    HEM_VERIFY_NOT_VALID = 3   /* the device's false, or an ECDSA half
                                * longer than the key's curve size */
};

typedef struct {
    const char *passphrase;
    bool        mobile;
    const char *kid;        /* the key: 32 hex chars */
    const char *alg;        /* --alg: the sign vocabulary (NULL = the key
                             * family's default, REQ-TOOL-008) */
    const char *sig;        /* --sig BYTES (REQ-TOOL-040): b64: / hex: /
                             * file: - the three forms sign prints */
    const char *in_path;    /* --in FILE: the message (NULL = `in`) */
    const char *sigctx;     /* --sigctx STR: 1..255 bytes, as sign */
    bool        p1363;      /* --p1363: the ECDSA signature is raw r || s */
    bool        check_firmware; /* REQ-TOOL-031 after the local checks */
    FILE       *out;        /* NULL -> stdout */
    FILE       *err;        /* NULL -> stderr */
    FILE       *in;         /* the message's stream (NULL -> stdin) */
} hem_verify_opts;

/* `hem-tool verify KID --sig BYTES [--alg ALG] [--in FILE] [--sigctx STR]
 * [--p1363]` (REQ-TOOL-055): `signature: valid` on stdout and 0, or
 * `signature: NOT valid` on stderr and 3. */
int hem_verify_run(ehem_ctx *ctx, const hem_verify_opts *o);

#endif /* HEM_VERIFY_CMD_H */
