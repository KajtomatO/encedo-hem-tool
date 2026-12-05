/*
 * sign.c — hem-tool `sign` subcommand: sign a file/stdin message with a
 * device key.
 *
 * implements: REQ-TOOL-008
 *
 * Public-API-only (include/ehem/), so the same code drives the real device
 * from main() and the fake transport from the unit test.
 */
#include "sign.h"
#include "tool_auth.h"

#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#endif

#include "ehem/auth.h"
#include "ehem/crypto.h"
#include "ehem/keymgmt.h"

#include "keys.h"   /* hem_tool_kid_ok, hem_tool_fprint_b64/hex, exit codes */

/* Print the last-error detail recorded on the context (a device 400 adds
 * "the device rejected the request", REQ-TOOL-037). */
static void report(FILE *err, ehem_ctx *ctx, ehem_rc rc, const char *what)
{
    hem_tool_report(err, ctx, rc, what);
}

/* The canonical selector per signing family (REQ-TOOL-008); NULL for
 * families that cannot sign. ML-DSA keys sign pure ML-DSA. */
const char *hem_sign_default_alg(ehem_key_family family)
{
    switch (family) {
    case EHEM_KEY_FAMILY_SECP256R1:
    case EHEM_KEY_FAMILY_SECP256K1: return EHEM_SIGN_ALG_SHA256_ECDSA;
    case EHEM_KEY_FAMILY_SECP384R1: return EHEM_SIGN_ALG_SHA384_ECDSA;
    case EHEM_KEY_FAMILY_SECP521R1: return EHEM_SIGN_ALG_SHA512_ECDSA;
    case EHEM_KEY_FAMILY_ED25519:   return EHEM_SIGN_ALG_ED25519;
    case EHEM_KEY_FAMILY_ED448:     return EHEM_SIGN_ALG_ED448;
    case EHEM_KEY_FAMILY_MLDSA44:
    case EHEM_KEY_FAMILY_MLDSA65:
    case EHEM_KEY_FAMILY_MLDSA87:   return EHEM_MLDSA_MODE_PURE;
    default:                        return NULL;
    }
}

/* Raw r || s halves of at most 66 bytes (P-521): a DER INTEGER of at most 67
 * bytes, so every inner length is short-form; the SEQUENCE length can reach
 * 138 and takes the long form 0x81 above 127. */
#define ECDSA_RAW_MAX 132u

size_t hem_sign_ecdsa_der_max(size_t raw_len)
{
    size_t half, body;
    if (raw_len < 2 || raw_len > ECDSA_RAW_MAX || (raw_len % 2) != 0) {
        return 0;
    }
    half = raw_len / 2;
    body = 2 * (2 + half + 1);
    return (body > 127 ? 3 : 2) + body;
}

/* One minimal DER INTEGER of the big-endian unsigned `v` (`n` bytes) at
 * `p`; returns its encoded length. */
static size_t der_uint(const uint8_t *v, size_t n, uint8_t *p)
{
    size_t skip = 0, len, pad;
    while (skip + 1 < n && v[skip] == 0) {
        skip++;
    }
    pad = (v[skip] & 0x80) ? 1 : 0;
    len = n - skip + pad;
    if (p != NULL) {
        p[0] = 0x02;
        p[1] = (uint8_t)len;
        if (pad) {
            p[2] = 0x00;
        }
        memcpy(p + 2 + pad, v + skip, n - skip);
    }
    return 2 + len;
}

size_t hem_sign_ecdsa_raw_to_der(const uint8_t *raw, size_t raw_len,
                                 uint8_t *der, size_t der_cap)
{
    size_t half, lr, ls, body, hdr;
    if (raw == NULL || der == NULL || hem_sign_ecdsa_der_max(raw_len) == 0) {
        return 0;
    }
    half = raw_len / 2;
    lr = der_uint(raw, half, NULL);
    ls = der_uint(raw + half, half, NULL);
    body = lr + ls;
    hdr = (body > 127) ? 3 : 2;
    if (hdr + body > der_cap) {
        return 0;
    }
    der[0] = 0x30;
    if (hdr == 3) {
        der[1] = 0x81;
        der[2] = (uint8_t)body;
    } else {
        der[1] = (uint8_t)body;
    }
    (void)der_uint(raw, half, der + hdr);
    (void)der_uint(raw + half, half, der + hdr + lr);
    return hdr + body;
}

/* One DER INTEGER at der[*pos] (strict: tag 0x02, a short-form length
 * 1..127, positive - never zero - minimal) into out[0 .. half), left-padded. 0, -1
 * malformed, -2 more significant bytes than `half`. */
static int der_read_uint(const uint8_t *der, size_t end, size_t *pos,
                         size_t half, uint8_t *out)
{
    size_t p = *pos, len;
    const uint8_t *v;

    if (p + 2 > end || der[p] != 0x02 || (der[p + 1] & 0x80) != 0) {
        return -1;
    }
    len = der[p + 1];
    p += 2;
    if (len == 0 || p + len > end) {
        return -1;
    }
    v = der + p;
    if ((v[0] & 0x80) != 0) {
        return -1;                       /* negative */
    }
    if (len == 1 && v[0] == 0x00) {
        return -1;                       /* zero: not positive */
    }
    if (len > 1 && v[0] == 0x00 && (v[1] & 0x80) == 0) {
        return -1;                       /* not minimal */
    }
    *pos = p + len;
    if (v[0] == 0x00 && len > 1) {
        v++;
        len--;                           /* the sign byte */
    }
    if (len > half) {
        return -2;
    }
    memset(out, 0, half - len);
    memcpy(out + (half - len), v, len);
    return 0;
}

int hem_sign_ecdsa_der_to_raw(const uint8_t *der, size_t der_len, size_t half,
                              uint8_t *raw, size_t raw_cap, size_t *raw_len)
{
    size_t body, pos, end;
    int rc;

    if (der == NULL || raw == NULL || raw_len == NULL || half == 0 ||
        half > HEM_SIGN_ECDSA_HALF_MAX || raw_cap < 2 * half ||
        der_len < 2 || der[0] != 0x30) {
        return -1;
    }
    if (der[1] < 0x80) {
        body = der[1];
        pos = 2;
    } else if (der[1] == 0x81 && der_len >= 3 && der[2] >= 0x80) {
        body = der[2];                   /* the minimal long form */
        pos = 3;
    } else {
        return -1;
    }
    if (pos + body != der_len) {
        return -1;                       /* short, or bytes after it */
    }
    end = der_len;
    /* Both integers are parsed for structure before a -2 is reported, so a
     * malformed s is a usage error whatever r looks like. */
    {
        uint8_t scratch[HEM_SIGN_ECDSA_HALF_MAX];
        rc = der_read_uint(der, end, &pos, HEM_SIGN_ECDSA_HALF_MAX, scratch);
        if (rc == 0) {
            rc = der_read_uint(der, end, &pos, HEM_SIGN_ECDSA_HALF_MAX,
                               scratch);
        }
        if (rc == 0 && pos != end) {
            rc = -1;                     /* a third element */
        }
        if (rc != 0) {
            return rc;
        }
    }
    /* Structure good: now against this curve's size. */
    pos = (der[1] < 0x80) ? 2 : 3;
    rc = der_read_uint(der, end, &pos, half, raw);
    if (rc == 0) {
        rc = der_read_uint(der, end, &pos, half, raw + half);
    }
    if (rc != 0) {
        return rc;
    }
    *raw_len = 2 * half;
    return 0;
}

/* An ECDSA selector (SHA*WithECDSA, the prehashed "ECDSA"): the device's raw
 * r || s goes out as DER (sign.h) unless --p1363. */
bool hem_sign_alg_is_ecdsa(const char *alg)
{
    return alg != NULL && strstr(alg, "ECDSA") != NULL;
}

bool hem_sign_alg_is_mldsa(const char *alg)
{
    return alg != NULL &&
           (strcmp(alg, EHEM_MLDSA_MODE_PURE) == 0 ||
            strcmp(alg, EHEM_MLDSA_MODE_HASH_SHA256) == 0 ||
            strcmp(alg, EHEM_MLDSA_MODE_HASH_SHA384) == 0 ||
            strcmp(alg, EHEM_MLDSA_MODE_HASH_SHA512) == 0 ||
            strcmp(alg, EHEM_MLDSA_MODE_MU) == 0);
}

/* The exact input length of an ML-DSA prehash mode (the digest or mu), 0 for
 * pure ML-DSA (any message length). */
size_t hem_sign_mldsa_input_len(const char *mode)
{
    if (mode == NULL) return 0;
    if (strcmp(mode, EHEM_MLDSA_MODE_HASH_SHA256) == 0) return 32;
    if (strcmp(mode, EHEM_MLDSA_MODE_HASH_SHA384) == 0) return 48;
    if (strcmp(mode, EHEM_MLDSA_MODE_HASH_SHA512) == 0) return 64;
    if (strcmp(mode, EHEM_MLDSA_MODE_MU) == 0) return 64;
    return 0;
}

/* The local checks that depend on the selector (exit 2, no sign request):
 * --deterministic with ML-DSA, --sigctx with ML-DSA-mu, --p1363 with a
 * signature that is not ECDSA, an ML-DSA prehash of the wrong length. */
static int check_alg(const hem_sign_opts *o, const char *alg, size_t msg_len,
                     FILE *err)
{
    if (hem_sign_alg_is_mldsa(alg)) {
        size_t want = hem_sign_mldsa_input_len(alg);
        if (o->deterministic) {
            fprintf(err, "error: --deterministic does not apply to ML-DSA - "
                         "the device's ML-DSA signatures are hedged\n");
            return HEM_SIGN_USAGE;
        }
        if (o->sigctx != NULL && strcmp(alg, EHEM_MLDSA_MODE_MU) == 0) {
            fprintf(err, "error: --sigctx does not apply to ML-DSA-mu - the "
                         "context is inside mu\n");
            return HEM_SIGN_USAGE;
        }
        if (want != 0 && msg_len != want) {
            fprintf(err, "error: %s signs a %lu-byte input (got %lu bytes)\n",
                    alg, (unsigned long)want, (unsigned long)msg_len);
            return HEM_SIGN_USAGE;
        }
    }
    if (o->p1363 && !hem_sign_alg_is_ecdsa(alg)) {
        fprintf(err, "error: --p1363 applies to ECDSA signatures only (%s "
                     "signatures have one form)\n", alg);
        return HEM_SIGN_USAGE;
    }
    return HEM_SIGN_OK;
}

/*
 * Read the whole message from `f` into buf (cap EHEM_SIGN_MSG_MAX + 1 so an
 * oversized input is detectable). Returns the byte count.
 */
static size_t read_message(FILE *f, uint8_t *buf, size_t cap)
{
    size_t n = 0;
    while (n < cap) {
        size_t got = fread(buf + n, 1, cap - n, f);
        if (got == 0) {
            break;
        }
        n += got;
    }
    return n;
}

int hem_sign_run(ehem_ctx *ctx, const hem_sign_opts *o)
{
    FILE *out = (o->out != NULL) ? o->out : stdout;
    FILE *err = (o->err != NULL) ? o->err : stderr;
    static uint8_t msg[EHEM_SIGN_MSG_MAX + 1];
    size_t msg_len;
    const char *alg = o->alg;
    const char *mldsa_mode = NULL;   /* NULL = pure ML-DSA, no mode sent */
    ehem_signature *sig = NULL;
    ehem_mldsa_signature *msig = NULL;
    uint8_t der[3 + 2 * (2 + ECDSA_RAW_MAX / 2 + 1)];
    const uint8_t *sig_bytes;
    size_t sig_len;
    size_t ctx_len = (o->sigctx != NULL) ? strlen(o->sigctx) : 0;
    ehem_rc rc;
    int ret;

    if (!hem_tool_kid_ok(o->kid)) {
        fprintf(err, "error: 'sign' needs a key id (exactly 32 hex chars)\n");
        return HEM_SIGN_USAGE;
    }
    if (o->sigctx != NULL && (ctx_len == 0 || ctx_len > EHEM_SIGN_SIG_CTX_MAX)) {
        fprintf(err, "error: --sigctx must be 1..%d bytes\n",
                EHEM_SIGN_SIG_CTX_MAX);
        return HEM_SIGN_USAGE;
    }

    /* Read the message BEFORE any network traffic so input errors stay
     * cheap. Binary-safe: file opened "rb"; stdin switched to binary on
     * Windows so CRLF translation cannot corrupt the bytes being signed. */
    if (o->in_path != NULL) {
        FILE *f = fopen(o->in_path, "rb");
        if (f == NULL) {
            fprintf(err, "error: cannot read '%s'\n", o->in_path);
            return HEM_SIGN_USAGE;
        }
        msg_len = read_message(f, msg, sizeof msg);
        fclose(f);
    } else {
        FILE *f = (o->in != NULL) ? o->in : stdin;
#ifdef _WIN32
        _setmode(_fileno(f), _O_BINARY);
#endif
        msg_len = read_message(f, msg, sizeof msg);
    }
    if (msg_len == 0) {
        fprintf(err, "error: empty message - the device rejects a "
                     "zero-length input\n");
        return HEM_SIGN_USAGE;
    }
    if (msg_len > EHEM_SIGN_MSG_MAX) {
        fprintf(err, "error: message exceeds the device cap of %d bytes\n",
                EHEM_SIGN_MSG_MAX);
        return HEM_SIGN_USAGE;
    }
    if (alg != NULL) {
        ret = check_alg(o, alg, msg_len, err);
        if (ret != HEM_SIGN_OK) {
            return ret;
        }
        if (hem_sign_alg_is_mldsa(alg)) {
            mldsa_mode = alg;    /* the literal, sent as the mode member */
        }
    }

    ret = hem_tool_firmware_gate(ctx, o->check_firmware, o->passphrase,
                                 o->mobile, err);
    if (ret != 0) {
        return ret;
    }
    rc = hem_tool_login(ctx, o->passphrase, o->mobile, err);
    if (rc != EHEM_OK) {
        return hem_tool_login_exit(rc, HEM_SIGN_USAGE, HEM_SIGN_RUNTIME);
    }

    /*
     * --alg omitted: one ehem_key_get + REQ-KEY-006 classification picks the
     * family's canonical selector. The get rides the same keymgmt:use:<kid>
     * token the sign needs (REQ-OPS-001 shared cache) — one extra request,
     * no extra login (REQ-TOOL-033).
     */
    if (alg == NULL) {
        ehem_key_details *d = NULL;
        ehem_key_type_info info;

        rc = ehem_key_get(ctx, o->kid, &d);
        if (rc == EHEM_ERR_NOT_FOUND) {
            fprintf(err, "error: key not found: %s\n", o->kid);
            return HEM_SIGN_RUNTIME;
        }
        if (rc != EHEM_OK) {
            report(err, ctx, rc, "sign (key-type lookup)");
            return hem_tool_fail_exit(ctx, rc, err, HEM_SIGN_USAGE,
                                      HEM_SIGN_RUNTIME);
        }
        (void)ehem_key_type_parse(d->type, &info);
        alg = hem_sign_default_alg(info.family);
        if (alg == NULL) {
            fprintf(err, "error: key type '%s' has no signing algorithm - "
                         "pass --alg explicitly if this is wrong\n", d->type);
            ehem_key_details_free(d);
            return HEM_SIGN_RUNTIME;
        }
        fprintf(err, "note: using %s (from key type %s)\n", alg, d->type);
        ehem_key_details_free(d);   /* alg is a static selector literal */
        ret = check_alg(o, alg, msg_len, err);
        if (ret != HEM_SIGN_OK) {
            return ret;
        }
        /* An ML-DSA key without --alg: pure ML-DSA, no mode member (the
         * device default; the body is the 1.x one). */
    }

    if (hem_sign_alg_is_mldsa(alg)) {
        rc = ehem_mldsa_sign(ctx, o->kid, mldsa_mode, msg, msg_len,
                             (const uint8_t *)o->sigctx, ctx_len, &msig);
    } else {
        rc = ehem_sign(ctx, o->kid, alg, msg, msg_len,
                       (const uint8_t *)o->sigctx, ctx_len,
                       o->deterministic ? EHEM_SIGN_DETERMINISTIC : 0u, &sig);
    }
    if (rc == EHEM_ERR_NOT_FOUND) {      /* firmware 1.3.x: 404 */
        fprintf(err, "error: key not found: %s\n", o->kid);
        return HEM_SIGN_RUNTIME;
    }
    if (rc != EHEM_OK) {
        report(err, ctx, rc, "sign");
        return hem_tool_fail_exit(ctx, rc, err, HEM_SIGN_USAGE,
                                  HEM_SIGN_RUNTIME);
    }

    if (msig != NULL) {
        sig_bytes = msig->sig;
        sig_len = msig->sig_len;
    } else {
        /* ECDSA: raw r || s from SDK 2.0 → the DER the 1.x output carried,
         * unless --p1363. A length that is no raw signature is passed
         * through as it came. EdDSA is raw RFC 8032 either way. */
        sig_bytes = sig->sig;
        sig_len = sig->sig_len;
        if (hem_sign_alg_is_ecdsa(alg) && !o->p1363) {
            size_t n = hem_sign_ecdsa_raw_to_der(sig->sig, sig->sig_len, der,
                                                 sizeof der);
            if (n > 0) {
                sig_bytes = der;
                sig_len = n;
            }
        }
    }

    switch (o->format) {
    case HEM_SIGN_OUT_RAW:
#ifdef _WIN32
        _setmode(_fileno(out), _O_BINARY);
#endif
        fwrite(sig_bytes, 1, sig_len, out);
        break;
    case HEM_SIGN_OUT_HEX:
        hem_tool_fprint_hex(out, sig_bytes, sig_len);
        fprintf(out, "\n");
        break;
    case HEM_SIGN_OUT_B64:
    default:
        hem_tool_fprint_b64(out, sig_bytes, sig_len);
        fprintf(out, "\n");
        break;
    }

    ehem_signature_free(sig);
    ehem_mldsa_signature_free(msig);
    return HEM_SIGN_OK;
}
