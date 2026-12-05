/*
 * mac_cmd.h — hem-tool `mac gen` / `mac verify`: HMAC a message with a
 * device key - a stored HMAC key, or the raw ECDH shared secret of a device
 * private key and one peer - and check a MAC the same way.
 *
 * implements: REQ-TOOL-057 (mac gen), REQ-TOOL-058 (mac verify: exit 3 no
 *             match)
 *
 * Public SDK API only (ehem_hmac, ehem_hmac_verify), so the same code drives
 * the real device from main() and the fake transport from the unit tests.
 * Every local check runs before the first request (the firmware check
 * included): a refusal is exit 2 with nothing sent.
 */
#ifndef HEM_MAC_CMD_H
#define HEM_MAC_CMD_H

#include <stdbool.h>
#include <stdio.h>

#include "ehem/ehem.h"

/* Exit codes (the tool convention; the common 13 / 14 / 15 / 16 besides).
 * conformance/exit-codes.json "mac verify" lists 3. */
enum {
    HEM_MAC_OK        = 0,
    HEM_MAC_RUNTIME   = 1,   /* login / device failure (a 400 too) */
    HEM_MAC_USAGE     = 2,   /* refused before any request */
    HEM_MAC_NOT_VALID = 3    /* mac verify: the MAC does not match */
};

typedef struct {
    const char *passphrase;
    bool        mobile;
    const char *kid;        /* a stored HMAC key, or (with a peer) an ECDH
                             * private key */
    const char *hash;       /* --hash H: required with a peer, refused
                             * without one (the key's type fixes it) */
    const char *peer_kid;   /* --peer-kid KID2 */
    const char *peer_pub;   /* --peer-pub FILE */
    const char *in_path;    /* --in FILE: the message (NULL = `in`) */
    const char *mac;        /* mac verify: --mac BYTES (REQ-TOOL-040) */
    bool        hex;        /* mac gen: --hex */
    bool        raw;        /* mac gen: --raw */
    bool        check_firmware; /* REQ-TOOL-031 after the local checks */
    FILE       *out;        /* NULL -> stdout */
    FILE       *err;        /* NULL -> stderr */
    FILE       *in;         /* the message's stream (NULL -> stdin) */
} hem_mac_opts;

/* `hem-tool mac gen KID [--hash H] [--peer-kid KID2 | --peer-pub FILE]
 * [--in FILE] [--hex | --raw]` (REQ-TOOL-057): the MAC on stdout. */
int hem_mac_gen_run(ehem_ctx *ctx, const hem_mac_opts *o);

/* `hem-tool mac verify KID --mac BYTES [--hash H] [--peer-kid KID2 |
 * --peer-pub FILE] [--in FILE]` (REQ-TOOL-058): `mac: valid` on stdout and
 * 0, or `mac: NOT valid` on stderr and 3. */
int hem_mac_verify_run(ehem_ctx *ctx, const hem_mac_opts *o);

#endif /* HEM_MAC_CMD_H */
