/*
 * ecdh_cmd.h — hem-tool `ecdh KID`: ECDH between a device private key and
 * one peer - the raw shared secret, a digest of it, or HKDF output derived
 * inside the device.
 *
 * implements: REQ-TOOL-056 (the three outputs, their local checks, the
 *             device's raw-secret refusal as exit 3, the outputs as secret
 *             outputs, REQ-TOOL-038)
 *
 * Public SDK API only (ehem_ecdh, ehem_ecdh_hkdf), so the same code drives
 * the real device from main() and the fake transport from the unit tests.
 * Every local check runs before the first request (the firmware check
 * included): a refusal is exit 2 with nothing sent.
 */
#ifndef HEM_ECDH_CMD_H
#define HEM_ECDH_CMD_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#include "ehem/ehem.h"

/* Exit codes (the tool convention; the common 13 / 14 / 15 / 16 besides).
 * conformance/exit-codes.json "ecdh" lists 3. */
enum {
    HEM_ECDH_OK          = 0,
    HEM_ECDH_RUNTIME     = 1,  /* login / device failure (a 400 too) */
    HEM_ECDH_USAGE       = 2,  /* refused before any request */
    HEM_ECDH_RAW_REFUSED = 3   /* the device refused the raw shared secret:
                                * no raw_ecdh_enabled policy, no ECDH_RAW
                                * key mode */
};

typedef struct {
    const char *passphrase;
    bool        mobile;
    const char *kid;        /* the device's ECDH private key */
    const char *peer_kid;   /* --peer-kid KID2: a stored peer key */
    const char *peer_pub;   /* --peer-pub FILE: the raw peer public key */
    const char *hash;       /* --hash H: SHA2-256 .. SHA3-512 */
    const char *hkdf;       /* --hkdf ALG: HKDF-SHA2-256 / -384 / -512 */
    const char *salt;       /* --salt BYTES (--hkdf only, REQ-TOOL-040) */
    const char *info;       /* --info BYTES (--hkdf only) */
    const char *len;        /* --len N, 16..128 (--hkdf only; NULL = the
                             * hash size 32 / 48 / 64) */
    const char *out_path;   /* --out FILE: a NEW file (REQ-TOOL-038) */
    bool        hex;        /* --hex */
    bool        raw;        /* --raw */
    bool        check_firmware; /* REQ-TOOL-031 after the local checks */
    FILE       *out;        /* NULL -> stdout */
    FILE       *err;        /* NULL -> stderr */
} hem_ecdh_opts;

/* `hem-tool ecdh KID (--peer-kid KID2 | --peer-pub FILE) [--hash H | --hkdf
 * ALG [--salt BYTES] [--info BYTES] [--len N]] [--out FILE | --hex | --raw]`
 * (REQ-TOOL-056). */
int hem_ecdh_run(ehem_ctx *ctx, const hem_ecdh_opts *o);

/* True when `h` is one of the six hash selectors of the ECDH and HMAC
 * endpoints (EHEM_HASH_ALG_*, exactly so) - shared with `mac`. */
bool hem_ecdh_hash_ok(const char *h);

/*
 * The peer options shared by ecdh and mac (REQ-TOOL-056 / 057): `peer_kid`
 * 32 hex chars, `peer_pub` a readable file of 1..EHEM_ECDH_PUBKEY_MAX bytes
 * read into pub (cap >= EHEM_ECDH_PUBKEY_MAX), not both. `required`: one of
 * them must be given. Returns 0, or 2 after one line on `err` naming `cmd`.
 */
int hem_ecdh_peer_args(const char *cmd, const char *peer_kid,
                       const char *peer_pub, bool required, uint8_t *pub,
                       size_t *pub_len, FILE *err);

#endif /* HEM_ECDH_CMD_H */
