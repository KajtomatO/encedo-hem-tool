/*
 * hpke_cmd.h — hem-tool `hpke seal` / `hpke open` and the HPKE sealed-message
 * envelope.
 *
 * implements: REQ-TOOL-041 (hpke seal: to a device key, the X-Wing pair or
 *             an external public key; the envelope or the raw enc / ct),
 *             REQ-TOOL-042 (hpke open: the envelope or a foreign sealer's raw
 *             enc / ct; the plaintext a secret output; exit 3 when the
 *             message does not open),
 *             REQ-TOOL-043 (the envelope: one 7-bit ASCII text form, eight
 *             `name: value` lines; conformance/hpke-envelope.json)
 *
 * Lives in hem-tool-core so the CLI and the unit tests drive one code path,
 * using ONLY the public SDK API (ehem_hpke_seal / ehem_hpke_open).
 */
#ifndef HEM_HPKE_CMD_H
#define HEM_HPKE_CMD_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#include "ehem/ehem.h"
#include "ehem/crypto.h"

/* Exit codes: the tool convention plus `hpke open`'s own 3
 * (conformance/exit-codes.json "hpke open"). */
enum {
    HEM_HPKE_OK               = 0,  /* sealed / opened */
    HEM_HPKE_RUNTIME          = 1,  /* login / device failure (a 400 too) */
    HEM_HPKE_USAGE            = 2,  /* refused before any request */
    HEM_HPKE_OPEN_NOT_OPENED  = 3,  /* hpke open: the message did not open
                                     * (the device's 406: authentication) */
};

/* The envelope's version line and the largest envelope `hpke open` reads. */
#define HEM_HPKE_ENVELOPE_FORMAT "hem-tool-hpke-v1"
#define HEM_HPKE_ENVELOPE_MAX    8192

/* What `hpke open` takes from an envelope (REQ-TOOL-043: `suite` and `kem`
 * are informative and not kept). */
typedef struct {
    char     kdf[EHEM_HPKE_NAME_SIZE];
    char     aead[EHEM_HPKE_NAME_SIZE];
    uint8_t  enc[EHEM_HPKE_ENC_MAX];
    size_t   enc_len;
    uint8_t  ct[EHEM_HPKE_CT_MAX];
    size_t   ct_len;
} hem_hpke_envelope;

/*
 * Write the envelope of a sealed message on `f`: exactly the eight lines
 * format / mode / suite / kem / kdf / aead / enc / ct, each ended by one LF,
 * `suite` the three IANA ids as four lowercase hex digits joined by '-', enc
 * and ct standard padded base64. Returns 0, or -1 when the write fails.
 */
int hem_hpke_envelope_write(FILE *f, const ehem_hpke_suite *suite,
                            const uint8_t *enc, size_t enc_len,
                            const uint8_t *ct, size_t ct_len);

/*
 * Read an envelope (REQ-TOOL-043): the first line `format: hem-tool-hpke-v1`,
 * then each known field at most once in any order; kdf, aead, enc and ct
 * required; mode, when present, `base`; suite and kem not interpreted; LF or
 * CRLF line ends, an optional final line end and trailing blank lines
 * accepted. Returns 0 with *env filled, or -1 with *why (static, one line)
 * for anything else: another first line, an unknown or repeated field, a
 * value that is not strict base64, an enc of 0 or over 1568 bytes, a ct
 * outside 17..2064 bytes, an input over HEM_HPKE_ENVELOPE_MAX bytes.
 */
int hem_hpke_envelope_parse(const uint8_t *text, size_t len,
                            hem_hpke_envelope *env, const char **why);

typedef struct {
    const char *passphrase;   /* login passphrase (or mobile) */
    bool        mobile;       /* --mobile (REQ-TOOL-018) */
    const char *kid;          /* the recipient key in the device, or NULL */
    const char *x25519_kid;   /* --x25519-kid: X-Wing, kid the MLKEM768 key */
    const char *peer_pub;     /* --peer-pub FILE: an external public key */
    const char *kem;          /* --kem, with --peer-pub only */
    const char *kdf;          /* --kdf (NULL = the KEM's default) */
    const char *aead;         /* --aead (NULL = the KEM's default) */
    const char *info;         /* --info BYTES (REQ-TOOL-040) */
    const char *aad;          /* --aad BYTES */
    const char *in_path;      /* --in FILE (NULL = o->in / stdin) */
    const char *out_path;     /* --out FILE: the envelope (overwrites) */
    const char *enc_out;      /* --enc-out FILE: raw enc (with ct_out) */
    const char *ct_out;       /* --ct-out FILE: raw ct (with enc_out) */
    bool        check_firmware; /* the firmware check (REQ-TOOL-031) after
                                 * the local checks, before the login - the
                                 * CLI sets it; unit tests may leave it off */
    FILE       *out;          /* NULL -> stdout */
    FILE       *err;          /* NULL -> stderr */
    FILE       *in;           /* message source without in_path (NULL ->
                               * stdin) */
} hem_hpke_seal_opts;

typedef struct {
    const char *passphrase;
    bool        mobile;
    const char *kid;          /* the device key that opens (mode HPKE) */
    const char *x25519_kid;   /* --x25519-kid: the X-Wing pair's CURVE25519 */
    const char *in_path;      /* --in FILE: the envelope (NULL = o->in) */
    const char *enc_path;     /* --enc FILE: a foreign sealer's raw enc */
    const char *ct_path;      /* --ct FILE: its raw ct (ciphertext || tag) */
    const char *kdf;          /* --kdf, with --enc / --ct only */
    const char *aead;         /* --aead, with --enc / --ct only */
    const char *info;         /* --info BYTES: as on the sealing side */
    const char *aad;          /* --aad BYTES: as on the sealing side */
    const char *out_path;     /* --out FILE: the plaintext, a NEW file */
    bool        check_firmware;
    FILE       *out;
    FILE       *err;
    FILE       *in;
} hem_hpke_open_opts;

/* `hem-tool hpke seal ...` (REQ-TOOL-041). Every local refusal comes before
 * any request; returns HEM_HPKE_* or a common code (13 / 14 / 15 / 16). */
int hem_hpke_seal_run(ehem_ctx *ctx, const hem_hpke_seal_opts *o);

/* `hem-tool hpke open KID ...` (REQ-TOOL-042): HEM_HPKE_OPEN_NOT_OPENED when
 * the device's authentication fails. */
int hem_hpke_open_run(ehem_ctx *ctx, const hem_hpke_open_opts *o);

#endif /* HEM_HPKE_CMD_H */
