/*
 * sign.h — hem-tool `sign` subcommand.
 *
 * implements: REQ-TOOL-008 (`sign <kid>` — message from file/stdin, signature
 *             out; --alg optional with a classifier-driven default; ECDSA,
 *             EdDSA and ML-DSA; --deterministic; DER or --p1363 ECDSA),
 *             REQ-TOOL-055 (the helpers `verify` shares: the default
 *             selector, the selector classes, the DER-to-raw conversion)
 *
 * Lives in hem-tool-core (like keys.c / cert_install.c) so the CLI and the
 * unit tests drive one code path, using ONLY the public SDK API.
 */
#ifndef HEM_SIGN_H
#define HEM_SIGN_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#include "ehem/ehem.h"
#include "ehem/keymgmt.h"   /* ehem_key_family */

/* Exit codes (the tool convention shared with the keys subcommands). */
enum {
    HEM_SIGN_OK      = 0,  /* signature produced */
    HEM_SIGN_RUNTIME = 1,  /* login / device / non-signing-family failure */
    HEM_SIGN_USAGE   = 2   /* argument / environment / input error */
};

/* Output format for the signature. */
typedef enum {
    HEM_SIGN_OUT_B64 = 0,   /* padded base64 + newline (default) */
    HEM_SIGN_OUT_HEX,       /* lowercase hex + newline */
    HEM_SIGN_OUT_RAW        /* raw signature bytes ONLY (pipeline use) */
} hem_sign_format;

typedef struct {
    const char     *passphrase;  /* login passphrase; NULL → HEM_SIGN_USAGE */
    bool        mobile;       /* --mobile: push-confirm auth (REQ-TOOL-018) */
    const char     *kid;         /* 32 hex chars; NULL/malformed → USAGE, no I/O */
    const char     *alg;         /* REQ-OPS-001 selector, verbatim; NULL →
                                  * fetch the key type and pick the family's
                                  * canonical selector (REQ-TOOL-008 table) */
    const char     *in_path;     /* message file; NULL → read o->in / stdin */
    const char     *sigctx;      /* optional RFC 8032 / FIPS 204 context
                                  * (the literal bytes, 1..255) */
    bool            deterministic; /* --deterministic: RFC 6979 ECDSA nonce */
    bool            p1363;       /* --p1363: ECDSA as raw r || s, not DER */
    hem_sign_format format;
    FILE           *out;         /* signature (NULL → stdout) */
    FILE           *err;         /* diagnostics (NULL → stderr) */
    FILE           *in;          /* message source when in_path is NULL
                                  * (NULL → stdin; tests inject a tmpfile) */
    bool        check_firmware; /* REQ-TOOL-031 after the local checks
                                 * (hem_tool_firmware_gate) */
} hem_sign_opts;

/*
 * ECDSA output format. SDK 2.0 / firmware 1.3.x return an ECDSA signature as
 * raw r || s (IEEE P1363: 64 / 96 / 132 bytes for P-256 and secp256k1 /
 * P-384 / P-521); hem-tool 1.x printed the DER ECDSA-Sig-Value firmware
 * 1.2.2 returned, so `sign` re-encodes the raw form to DER and its output
 * bytes stay what they were. EdDSA (raw RFC 8032) is unchanged.
 */

/* The largest DER encoding of a raw r || s of `raw_len` bytes (both halves
 * with the high bit set, no leading zero): 72 for 64, 104 for 96, 141 for
 * 132. 0 for a length that is not a valid raw ECDSA signature. */
size_t hem_sign_ecdsa_der_max(size_t raw_len);

/* Encode the raw r || s `raw` (`raw_len` even, 2..132 bytes) as a DER
 * SEQUENCE { INTEGER r, INTEGER s } (minimal integers: leading zero bytes
 * dropped, one 0x00 added before a set high bit). Returns the DER length
 * written to `der`, or 0 for a bad length or a `der_cap` that is too small
 * (hem_sign_ecdsa_der_max(raw_len) always fits). */
size_t hem_sign_ecdsa_raw_to_der(const uint8_t *raw, size_t raw_len,
                                 uint8_t *der, size_t der_cap);

/*
 * implements: REQ-TOOL-055 - the inverse of hem_sign_ecdsa_raw_to_der(),
 * for `verify`: a strict DER ECDSA-Sig-Value (one SEQUENCE, two positive
 * minimal INTEGERs, short-form lengths except the SEQUENCE's 0x81 above 127,
 * nothing after it) to the raw r || s, each half left-padded to `half`
 * bytes (32 / 48 / 66 / 32 - the key's curve size). Returns 0 with *raw_len
 * = 2 * half; -1 for a malformed DER (or `half` 0 / above 66, a small
 * `raw_cap`); -2 when an integer has more significant bytes than `half` (not
 * a signature of this curve).
 */
int hem_sign_ecdsa_der_to_raw(const uint8_t *der, size_t der_len, size_t half,
                              uint8_t *raw, size_t raw_cap, size_t *raw_len);

/* The largest ECDSA half (P-521: 66 bytes). */
#define HEM_SIGN_ECDSA_HALF_MAX 66u

/* True when `alg` is one of the five ML-DSA mode literals (REQ-TOOL-008:
 * they select the ML-DSA signing operation). */
bool hem_sign_alg_is_mldsa(const char *alg);

/* True when `alg` is an ECDSA selector (SHA*WithECDSA, the prehashed
 * "ECDSA"): the forms DER / --p1363 apply (REQ-TOOL-008 / 055). */
bool hem_sign_alg_is_ecdsa(const char *alg);

/* The canonical selector of a signing family (REQ-TOOL-008: SHA*WithECDSA by
 * curve, Ed25519, Ed448, pure ML-DSA); NULL for a family that cannot sign.
 * Shared by sign and verify (REQ-TOOL-055). */
const char *hem_sign_default_alg(ehem_key_family family);

/* The exact input length of an ML-DSA prehash mode (the digest or mu); 0 for
 * pure ML-DSA and for a literal that is no ML-DSA mode. */
size_t hem_sign_mldsa_input_len(const char *mode);

/*
 * `hem-tool sign <kid>` (REQ-TOOL-008): read the message (1..2048 bytes,
 * binary-safe), pick the selector (--alg verbatim, else one extra
 * ehem_key_get + REQ-KEY-006 classification riding the same per-KID token
 * as the sign), sign via ehem_sign (ECDSA / EdDSA) or ehem_mldsa_sign (an
 * ML-DSA mode, or an ML-DSA key without --alg: pure ML-DSA, no mode sent),
 * and write the signature to o->out in the chosen format (RAW keeps o->out
 * bytes-only; prose goes to o->err). ECDSA prints DER unless --p1363.
 * A non-signing family with no --alg is HEM_SIGN_RUNTIME naming the type.
 */
int hem_sign_run(ehem_ctx *ctx, const hem_sign_opts *o);

#endif /* HEM_SIGN_H */
