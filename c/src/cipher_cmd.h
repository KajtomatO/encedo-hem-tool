/*
 * cipher_cmd.h - hem-tool `cipher encrypt|decrypt|wrap|unwrap`: symmetric
 * encryption (AES-CBC, AES-GCM, ChaCha20-Poly1305) and RFC 3394 key wrap
 * with a stored AES key, or with a key the device derives from an ECDH
 * agreement of a device private key and one peer; and the cipher envelope
 * that `cipher encrypt` writes and `cipher decrypt` reads.
 *
 * implements: REQ-TOOL-059 (cipher encrypt), REQ-TOOL-060 (cipher decrypt:
 *             exit 3 when the device's authentication / padding check
 *             fails), REQ-TOOL-061 (the envelope: one 7-bit ASCII text form,
 *             `name: value` lines; conformance/cipher-envelope.json),
 *             REQ-TOOL-062 (cipher wrap), REQ-TOOL-063 (cipher unwrap: exit 3
 *             when the RFC 3394 integrity check fails), REQ-TOOL-038 (the
 *             plaintext and the unwrapped key material are secret outputs)
 *
 * Public SDK API only (ehem_encrypt / ehem_decrypt / ehem_wrap /
 * ehem_unwrap), so the same code drives the real device from main() and the
 * fake transport from the unit tests. Every local check runs before the
 * first request (the firmware check included): a refusal is exit 2 with
 * nothing sent.
 */
#ifndef HEM_CIPHER_CMD_H
#define HEM_CIPHER_CMD_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#include "ehem/ehem.h"
#include "ehem/crypto.h"

/* Exit codes (the tool convention; the common 13 / 14 / 15 / 16 besides).
 * conformance/exit-codes.json "cipher decrypt" and "cipher unwrap" list 3. */
enum {
    HEM_CIPHER_OK            = 0,
    HEM_CIPHER_RUNTIME       = 1,  /* login / device failure (a 400 too) */
    HEM_CIPHER_USAGE         = 2,  /* refused before any request */
    HEM_CIPHER_NOT_DECRYPTED = 3,  /* decrypt: the device's 406 - an AEAD tag
                                    * that does not verify, a bad CBC padding */
    HEM_CIPHER_UNWRAP_FAILED = 3   /* unwrap: the device's 406 - the RFC 3394
                                    * integrity check failed */
};

/* The envelope's version and the largest envelope `cipher decrypt` reads. */
#define HEM_CIPHER_ENVELOPE_FORMAT "hem-tool-cipher-v1"
#define HEM_CIPHER_ENVELOPE_MAX    8192

/* What `cipher decrypt` takes from an envelope (REQ-TOOL-061). */
typedef struct {
    char    alg[24];                        /* one of the seven selectors */
    uint8_t iv[EHEM_CIPHER_IV_MAX];
    size_t  iv_len;                         /* CBC 16; GCM 12 / 16; ChaCha 12 */
    uint8_t tag[EHEM_CIPHER_TAG_LEN];
    size_t  tag_len;                        /* AEAD 16; CBC 0 */
    uint8_t ct[EHEM_CIPHER_CT_MAX];
    size_t  ct_len;                         /* 1..2064; CBC whole blocks */
} hem_cipher_envelope;

/*
 * Write the envelope of one ciphertext on `f`: `format`, `alg`, `iv`, `tag`
 * (only when tag_len > 0) and `ct` lines in this order, each value standard
 * padded base64, each line ended by one LF. Returns 0, or -1 on a write
 * error.
 */
int hem_cipher_envelope_write(FILE *f, const char *alg,
                              const uint8_t *iv, size_t iv_len,
                              const uint8_t *tag, size_t tag_len,
                              const uint8_t *ct, size_t ct_len);

/*
 * Read an envelope (REQ-TOOL-061): the first line `format:
 * hem-tool-cipher-v1`, then alg / iv / tag / ct at most once each in any
 * order; LF or CRLF, an optional final line end and trailing blank lines
 * accepted. Returns 0 with *env filled, or -1 with *why (static, one line):
 * another first line, an unknown or repeated field, an alg other than the
 * seven literals, a value that is not strict base64, an iv the alg does not
 * take, a tag that is not 16 bytes or present for CBC / missing for AEAD, a
 * ct outside 1..2064 bytes or (CBC) not whole 16-byte blocks, more than 8192
 * bytes, a byte that is not 7-bit ASCII text.
 */
int hem_cipher_envelope_parse(const uint8_t *text, size_t len,
                              hem_cipher_envelope *env, const char **why);

/* The cipher kind of a selector: 0 unknown, else one of these. */
enum { HEM_CIPHER_KIND_CBC = 1, HEM_CIPHER_KIND_GCM, HEM_CIPHER_KIND_CHACHA };
int hem_cipher_kind(const char *alg);

/* One options struct for the four subcommands. */
typedef struct {
    const char *passphrase;
    bool        mobile;
    const char *kid;        /* a stored AES key, or (with a peer) an ECDH
                             * private key */
    const char *alg;        /* encrypt: required, the cipher; decrypt: with
                             * --ct only; wrap / unwrap: AES128 | AES192 |
                             * AES256, NULL = the device's AES256 */
    const char *peer_kid;   /* --peer-kid KID2 (the derived key) */
    const char *peer_pub;   /* --peer-pub FILE */
    const char *hkdf_ctx;   /* --hkdf-ctx BYTES (with a peer) */
    const char *salt;       /* --salt BYTES (with a peer) */
    const char *aad;        /* --aad BYTES (encrypt / decrypt, AEAD only) */
    const char *iv;         /* --iv BYTES: decrypt with --ct; wrap / unwrap
                             * the 8-byte RFC 3394 initial value */
    const char *tag;        /* --tag BYTES (decrypt with --ct, AEAD) */
    const char *in_path;    /* --in FILE (NULL = `in`) */
    const char *ct_path;    /* --ct FILE: decrypt's raw ciphertext */
    const char *out_path;   /* --out FILE */
    bool        hex;        /* wrap / unwrap: --hex */
    bool        raw;        /* wrap / unwrap: --raw */
    bool        check_firmware; /* REQ-TOOL-031 after the local checks */
    FILE       *out;        /* NULL -> stdout */
    FILE       *err;        /* NULL -> stderr */
    FILE       *in;         /* the input stream (NULL -> stdin) */
} hem_cipher_opts;

/* `hem-tool cipher encrypt KID --alg ALG [peer [--hkdf-ctx B] [--salt B]]
 * [--aad B] [--in FILE] [--out FILE]` (REQ-TOOL-059): the envelope. */
int hem_cipher_encrypt_run(ehem_ctx *ctx, const hem_cipher_opts *o);

/* `hem-tool cipher decrypt KID [--in FILE | --alg ALG --iv B [--tag B] --ct
 * FILE] [peer ...] [--aad B] [--out FILE]` (REQ-TOOL-060): the plaintext. */
int hem_cipher_decrypt_run(ehem_ctx *ctx, const hem_cipher_opts *o);

/* `hem-tool cipher wrap KID [--alg AES128|AES192|AES256] [peer ...] [--iv B]
 * [--in FILE] [--out FILE | --hex | --raw]` (REQ-TOOL-062): the blob. */
int hem_cipher_wrap_run(ehem_ctx *ctx, const hem_cipher_opts *o);

/* `hem-tool cipher unwrap KID ...` (REQ-TOOL-063): the key material. */
int hem_cipher_unwrap_run(ehem_ctx *ctx, const hem_cipher_opts *o);

/* The derivation formulas and the envelope as a help paragraph (registry
 * `more` callbacks, REQ-TOOL-020). */
void hem_cipher_help(FILE *f);
void hem_cipher_wrap_help(FILE *f);

#endif /* HEM_CIPHER_CMD_H */
