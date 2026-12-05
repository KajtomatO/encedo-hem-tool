/*
 * verify_cmd.c — hem-tool `verify KID` (see verify_cmd.h).
 *
 * implements: REQ-TOOL-055
 *
 * Public-API-only (include/ehem/), so the same code drives the real device
 * from main() and the fake transport from the unit tests.
 */
#include "verify_cmd.h"

#include <stdint.h>
#include <string.h>

#include "ehem/auth.h"
#include "ehem/crypto.h"
#include "ehem/keymgmt.h"

#include "bytes_arg.h"
#include "cmd_io.h"
#include "keys.h"        /* hem_tool_kid_ok */
#include "sign.h"        /* the selector helpers, hem_sign_ecdsa_der_to_raw */
#include "tool_auth.h"

static FILE *or_stderr(FILE *f) { return (f != NULL) ? f : stderr; }

/* The ECDSA curve size (one half of r || s) of a key family; 0 for a family
 * that does not sign ECDSA. */
static size_t ecdsa_half(const ehem_key_type_info *info)
{
    switch (info->family) {
    case EHEM_KEY_FAMILY_SECP256R1:
    case EHEM_KEY_FAMILY_SECP384R1:
    case EHEM_KEY_FAMILY_SECP521R1:
    case EHEM_KEY_FAMILY_SECP256K1:
        return info->sig_len / 2;
    default:
        return 0;
    }
}

/* The local checks that depend on the selector (exit 2, no verify request):
 * an ML-DSA prehash of the wrong length, --sigctx with ML-DSA-mu, --p1363
 * with a signature that is not ECDSA - sign's rules (REQ-TOOL-008). */
static int check_alg(const hem_verify_opts *o, const char *alg,
                     size_t msg_len, FILE *err)
{
    if (hem_sign_alg_is_mldsa(alg)) {
        size_t want = hem_sign_mldsa_input_len(alg);
        if (o->sigctx != NULL && strcmp(alg, EHEM_MLDSA_MODE_MU) == 0) {
            fprintf(err, "error: --sigctx does not apply to ML-DSA-mu - the "
                         "context is inside mu\n");
            return HEM_VERIFY_USAGE;
        }
        if (want != 0 && msg_len != want) {
            fprintf(err, "error: %s checks a %lu-byte input (got %lu bytes) "
                         "- the bytes sign read\n", alg, (unsigned long)want,
                    (unsigned long)msg_len);
            return HEM_VERIFY_USAGE;
        }
    }
    if (o->p1363 && !hem_sign_alg_is_ecdsa(alg)) {
        fprintf(err, "error: --p1363 applies to ECDSA signatures only (%s "
                     "signatures have one form)\n", alg);
        return HEM_VERIFY_USAGE;
    }
    return HEM_VERIFY_OK;
}

static void bad_der(FILE *err)
{
    fprintf(err, "error: --sig is not a DER ECDSA signature (one SEQUENCE "
                 "of two positive minimal INTEGERs, nothing after it) - "
                 "pass --p1363 for a raw r || s\n");
}

static int not_valid(FILE *err, const char *why)
{
    fprintf(err, "signature: NOT valid%s%s\n", why != NULL ? " - " : "",
            why != NULL ? why : "");
    return HEM_VERIFY_NOT_VALID;
}

int hem_verify_run(ehem_ctx *ctx, const hem_verify_opts *o)
{
    FILE *out = (o->out != NULL) ? o->out : stdout;
    FILE *err = or_stderr(o->err);
    static uint8_t msg[EHEM_SIGN_MSG_MAX];
    static uint8_t sig[EHEM_MLDSA_SIG_MAX];
    uint8_t raw[2 * HEM_SIGN_ECDSA_HALF_MAX];
    size_t msg_len = 0, sig_len = 0, ctx_len = 0;
    const uint8_t *sig_bytes = sig;
    const char *alg = o->alg;
    bool over = false;
    ehem_rc rc;
    int ret;

    if (!hem_tool_kid_ok(o->kid)) {
        fprintf(err, "error: 'verify' needs a key id KID (exactly 32 hex "
                     "chars)\n");
        return HEM_VERIFY_USAGE;
    }
    if (o->sigctx != NULL) {
        ctx_len = strlen(o->sigctx);
        if (ctx_len == 0 || ctx_len > EHEM_SIGN_SIG_CTX_MAX) {
            fprintf(err, "error: --sigctx must be 1..%d bytes\n",
                    EHEM_SIGN_SIG_CTX_MAX);
            return HEM_VERIFY_USAGE;
        }
    }
    if (o->sig == NULL) {
        fprintf(err, "error: 'verify' needs --sig BYTES - b64:<sign's "
                     "output>, hex:<sign --hex output> or file:<the sign "
                     "--raw file>\n");
        return HEM_VERIFY_USAGE;
    }
    if (hem_bytes_option("--sig", o->sig, sig, sizeof sig, &sig_len,
                         err) != 0) {
        if (strchr(o->sig, ':') == NULL) {
            /* An output file of sign given as is: the forms that read it. */
            fprintf(err, "(the signature sign printed: --sig b64:\"$(cat FILE)\" for "
                         "its base64 line, hex:... for --hex, file:FILE for "
                         "the --raw file)\n");
        }
        return HEM_VERIFY_USAGE;
    }
    if (sig_len == 0) {
        fprintf(err, "error: --sig is empty\n");
        return HEM_VERIFY_USAGE;
    }
    if (hem_io_read_all(o->in_path, o->in, msg, sizeof msg, &msg_len,
                        &over) != 0) {
        fprintf(err, "error: cannot read '%s'\n",
                o->in_path != NULL ? o->in_path : "stdin");
        return HEM_VERIFY_USAGE;
    }
    if (msg_len == 0) {
        fprintf(err, "error: empty message - the device rejects a "
                     "zero-length input\n");
        return HEM_VERIFY_USAGE;
    }
    if (over) {
        fprintf(err, "error: message exceeds the device cap of %d bytes\n",
                EHEM_SIGN_MSG_MAX);
        return HEM_VERIFY_USAGE;
    }
    if (alg != NULL) {
        ret = check_alg(o, alg, msg_len, err);
        if (ret != HEM_VERIFY_OK) {
            return ret;
        }
        /* The DER structure is checked before any request; its integers
         * are checked against the key's curve once the key is read. */
        if (hem_sign_alg_is_ecdsa(alg) && !o->p1363) {
            size_t n = 0;
            if (hem_sign_ecdsa_der_to_raw(sig, sig_len,
                                          HEM_SIGN_ECDSA_HALF_MAX, raw,
                                          sizeof raw, &n) == -1) {
                bad_der(err);
                return HEM_VERIFY_USAGE;
            }
        }
    }

    ret = hem_tool_firmware_gate(ctx, o->check_firmware, o->passphrase,
                                 o->mobile, err);
    if (ret != 0) {
        return ret;
    }
    rc = hem_tool_login(ctx, o->passphrase, o->mobile, err);
    if (rc != EHEM_OK) {
        return hem_tool_login_exit(rc, HEM_VERIFY_USAGE, HEM_VERIFY_RUNTIME);
    }

    /*
     * The key's type: for the default selector, and for the curve size of
     * the DER conversion. The get rides the keymgmt:use:<KID> token the
     * verify needs (one login / one push, REQ-TOOL-033). Not needed for an
     * explicit selector whose signature goes as it came.
     */
    if (alg == NULL || (hem_sign_alg_is_ecdsa(alg) && !o->p1363)) {
        ehem_key_details *d = NULL;
        ehem_key_type_info info;

        rc = ehem_key_get(ctx, o->kid, &d);
        if (rc == EHEM_ERR_NOT_FOUND) {
            fprintf(err, "error: key not found: %s\n", o->kid);
            return HEM_VERIFY_RUNTIME;
        }
        if (rc != EHEM_OK) {
            hem_tool_report(err, ctx, rc, "verify (key-type lookup)");
            return hem_tool_fail_exit(ctx, rc, err, HEM_VERIFY_USAGE,
                                      HEM_VERIFY_RUNTIME);
        }
        memset(&info, 0, sizeof info);
        (void)ehem_key_type_parse(d->type, &info);
        if (alg == NULL) {
            alg = hem_sign_default_alg(info.family);
            if (alg == NULL) {
                fprintf(err, "error: key type '%s' has no signature "
                             "algorithm - pass --alg if this is wrong\n",
                        d->type);
                ehem_key_details_free(d);
                return HEM_VERIFY_RUNTIME;
            }
            fprintf(err, "note: using %s (from key type %s)\n", alg, d->type);
            ret = check_alg(o, alg, msg_len, err);
            if (ret != HEM_VERIFY_OK) {
                ehem_key_details_free(d);
                return ret;
            }
        }
        if (hem_sign_alg_is_ecdsa(alg) && !o->p1363) {
            size_t half = ecdsa_half(&info), n = 0;
            int dr;
            if (half == 0) {
                fprintf(err, "error: key type '%s' is not an ECDSA key: no "
                             "curve size for the DER signature (pass "
                             "--p1363 with the raw r || s, or another "
                             "--alg)\n", d->type);
                ehem_key_details_free(d);
                return HEM_VERIFY_RUNTIME;
            }
            ehem_key_details_free(d);
            dr = hem_sign_ecdsa_der_to_raw(sig, sig_len, half, raw,
                                           sizeof raw, &n);
            if (dr == -1) {
                bad_der(err);
                return HEM_VERIFY_USAGE;
            }
            if (dr != 0) {
                fprintf(err, "an ECDSA integer is longer than the key's "
                             "%lu-byte curve size: not this key's "
                             "signature\n", (unsigned long)half);
                return not_valid(err, NULL);
            }
            sig_bytes = raw;
            sig_len = n;
        } else {
            ehem_key_details_free(d);
        }
    }

    if (hem_sign_alg_is_mldsa(alg)) {
        /* An explicit mode is sent as given; the default (an ML-DSA key
         * without --alg) is pure ML-DSA with no mode member, as sign. */
        rc = ehem_mldsa_verify(ctx, o->kid, o->alg != NULL ? alg : NULL,
                               msg, msg_len, (const uint8_t *)o->sigctx,
                               ctx_len, sig_bytes, sig_len);
    } else {
        if (sig_len > EHEM_VERIFY_SIG_MAX) {
            fprintf(err, "the signature is %lu bytes - no ECDSA / EdDSA "
                         "signature is longer than %d\n",
                    (unsigned long)sig_len, EHEM_VERIFY_SIG_MAX);
            return not_valid(err, NULL);
        }
        rc = ehem_verify(ctx, o->kid, alg, msg, msg_len,
                         (const uint8_t *)o->sigctx, ctx_len, sig_bytes,
                         sig_len);
    }
    if (rc == EHEM_OK) {
        fprintf(out, "signature: valid\n");
        fflush(out);
        return HEM_VERIFY_OK;
    }
    if (rc == EHEM_ERR_VERIFY_FAILED) {
        return not_valid(err, NULL);
    }
    if (rc == EHEM_ERR_NOT_FOUND) {
        fprintf(err, "error: key not found: %s\n", o->kid);
        return HEM_VERIFY_RUNTIME;
    }
    hem_tool_report(err, ctx, rc, "verify");
    if (rc == EHEM_ERR_ARG && !hem_tool_rc_is_local_arg(ctx, rc)) {
        fprintf(err, "the selector does not fit the key, the key lacks the "
                     "ExDSA mode or a public part, an ECDSA digest has a bad "
                     "length, or a raw r || s is not 2 x the curve size\n");
    }
    return hem_tool_fail_exit(ctx, rc, err, HEM_VERIFY_USAGE,
                              HEM_VERIFY_RUNTIME);
}
