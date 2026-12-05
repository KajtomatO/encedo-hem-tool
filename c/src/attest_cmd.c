/*
 * attest_cmd.c - hem-tool `attest show` / `attest token` (see attest_cmd.h).
 *
 * implements: REQ-TOOL-064, REQ-TOOL-065
 *
 * Public-API-only (include/ehem/), so the same code drives the real device
 * from main() and the fake transport from the unit tests.
 */
#include "attest_cmd.h"

#include <stdint.h>
#include <string.h>

#include "ehem/auth.h"
#include "ehem/system.h"

#include "bytes_arg.h"
#include "cmd_io.h"
#include "keys.h"        /* hem_tool_kid_ok, hem_tool_fprint_hex */
#include "osrand.h"
#include "tool_auth.h"

static FILE *or_stderr(FILE *f) { return (f != NULL) ? f : stderr; }

/* --- 7-bit ASCII output (REQ-TOOL-029) ------------------------------------ */

/* The code point of the UTF-8 sequence at s[0 .. n) (strict: no overlong
 * forms, no surrogates, at most U+10FFFF); *used its length. -1 when s
 * starts no valid sequence. */
static long utf8_next(const unsigned char *s, size_t n, size_t *used)
{
    unsigned char c = s[0];
    size_t len, i;
    long cp, min;

    if (c < 0x80) {
        *used = 1;
        return c;
    }
    if ((c & 0xE0) == 0xC0) {
        len = 2; cp = c & 0x1F; min = 0x80;
    } else if ((c & 0xF0) == 0xE0) {
        len = 3; cp = c & 0x0F; min = 0x800;
    } else if ((c & 0xF8) == 0xF0) {
        len = 4; cp = c & 0x07; min = 0x10000;
    } else {
        return -1;
    }
    if (n < len) {
        return -1;
    }
    for (i = 1; i < len; i++) {
        if ((s[i] & 0xC0) != 0x80) {
            return -1;
        }
        cp = (cp << 6) | (s[i] & 0x3F);
    }
    if (cp < min || cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF)) {
        return -1;
    }
    *used = len;
    return cp;
}

void hem_attest_print_ascii(FILE *f, const char *s, size_t n)
{
    const unsigned char *p = (const unsigned char *)s;
    size_t i = 0, used;

    while (i < n) {
        unsigned char c = p[i];
        long cp;
        if (c >= 0x20 && c < 0x7F) {
            fputc(c, f);
            i++;
            continue;
        }
        if (c == '\t' || c == '\r' || c == '\n') {
            fputc(' ', f);
            i++;
            continue;
        }
        if (c < 0x20 || c == 0x7F) {
            fprintf(f, "\\u%04x", (unsigned)c);
            i++;
            continue;
        }
        cp = utf8_next(p + i, n - i, &used);
        if (cp < 0) {
            fputs("\\ufffd", f);
            i++;
            continue;
        }
        if (cp > 0xFFFF) {
            long v = cp - 0x10000;
            fprintf(f, "\\u%04lx\\u%04lx", 0xD800 + (v >> 10),
                    0xDC00 + (v & 0x3FF));
        } else {
            fprintf(f, "\\u%04lx", cp);
        }
        i += used;
    }
}

static void line(FILE *f, const char *name, const char *value)
{
    fprintf(f, "%s: ", name);
    hem_attest_print_ascii(f, value, strlen(value));
    fputc('\n', f);
}

/* --- shared --------------------------------------------------------------- */

/* The --nonce scratch: larger than the 64-byte limit, so every wrong
 * length gets the 32..64 message, not the decoder's cap line. */
#define NONCE_CAP 128u

/* --nonce: REQ-TOOL-040 BYTES of EHEM_ATTEST_NONCE_MIN..MAX. 0 with *len
 * (0 = not given), or HEM_ATTEST_USAGE after one line on `err`. `buf`
 * holds NONCE_CAP bytes. */
static int nonce_arg(const char *arg, uint8_t *buf, size_t *len, FILE *err)
{
    if (hem_bytes_option("--nonce", arg, buf, NONCE_CAP, len,
                         err) != 0) {
        return HEM_ATTEST_USAGE;
    }
    if (arg != NULL && (*len < EHEM_ATTEST_NONCE_MIN ||
                        *len > EHEM_ATTEST_NONCE_MAX)) {
        fprintf(err, "error: --nonce is the verifier's challenge, %d..%d "
                     "bytes (got %lu)\n", EHEM_ATTEST_NONCE_MIN,
                EHEM_ATTEST_NONCE_MAX, (unsigned long)*len);
        return HEM_ATTEST_USAGE;
    }
    return 0;
}

static void unverified_note(FILE *err, bool token)
{
    if (token) {
        fprintf(err, "note: UNVERIFIED - hem-tool checks neither the token's "
                     "ES256 signature nor its claims nor the proof of "
                     "possession\n");
    } else {
        fprintf(err, "note: UNVERIFIED - hem-tool checks no attestation "
                     "signature or certificate chain; verify the genuine "
                     "token's SIG with the crt / csr key before trusting it\n");
    }
}

static int connect_login(ehem_ctx *ctx, const hem_attest_opts *o, FILE *err)
{
    ehem_rc rc;
    int ret = hem_tool_firmware_gate(ctx, o->check_firmware, o->passphrase,
                                     o->mobile, err);
    if (ret != 0) {
        return ret;
    }
    rc = hem_tool_login(ctx, o->passphrase, o->mobile, err);
    if (rc != EHEM_OK) {
        return hem_tool_login_exit(rc, HEM_ATTEST_USAGE, HEM_ATTEST_RUNTIME);
    }
    return 0;
}

/* The secure-element step a PPA's bare 500 tag names (system.h). */
static const char *atecc_step(const char *tag)
{
    static const struct { const char *tag, *step; } STEPS[] = {
        { "atecc_1", "the certificate read" },
        { "atecc_2", "the CSR generation" },
        { "atecc_3", "the slot 1 key read" },
        { "atecc_4", "the JSON printing" },
        { "atecc_5", "the genuine token signing" },
        { "atecc_6", "the token (JWT) signing" },
    };
    size_t i;
    for (i = 0; tag != NULL && i < sizeof STEPS / sizeof STEPS[0]; i++) {
        if (strncmp(tag, STEPS[i].tag, strlen(STEPS[i].tag)) == 0) {
            return STEPS[i].step;
        }
    }
    return NULL;
}

static int fail(ehem_ctx *ctx, ehem_rc rc, const char *what, FILE *err)
{
    const ehem_error *e = ehem_last_error(ctx);
    const char *step;

    hem_tool_report(err, ctx, rc, what);
    if (rc == EHEM_ERR_AUTH_EXPIRED) {
        fprintf(err, "attestation needs a login; an uninitialised device has "
                     "none\n");
    }
    step = (e != NULL && e->http_status == 500) ? atecc_step(e->device_payload)
                                                : NULL;
    if (step != NULL) {
        fprintf(err, "the secure element failed at %s\n", step);
    }
    return hem_tool_fail_exit(ctx, rc, err, HEM_ATTEST_USAGE,
                              HEM_ATTEST_RUNTIME);
}

/* --- attest show (REQ-TOOL-064) ------------------------------------------- */

int hem_attest_show_run(ehem_ctx *ctx, const hem_attest_opts *o)
{
    FILE *out = (o->out != NULL) ? o->out : stdout;
    FILE *err = or_stderr(o->err);
    uint8_t nonce[NONCE_CAP];
    size_t nonce_len = 0;
    ehem_attestation_info *a = NULL;
    ehem_rc rc;
    int ret;

    if (nonce_arg(o->nonce, nonce, &nonce_len, err) != 0) {
        return HEM_ATTEST_USAGE;
    }
    unverified_note(err, false);
    ret = connect_login(ctx, o, err);
    if (ret != 0) {
        return ret;
    }
    rc = (nonce_len > 0)
             ? ehem_system_attestation_nonce(ctx, nonce, nonce_len, &a)
             : ehem_system_attestation(ctx, &a);
    if (rc != EHEM_OK) {
        const ehem_error *e = ehem_last_error(ctx);
        /* Only the SDK's binding refusal: a reply without `genuine` or a
         * body that is not JSON is EHEM_ERR_PROTOCOL as well (system.h). */
        if (rc == EHEM_ERR_PROTOCOL && nonce_len > 0 && e != NULL &&
            strstr(e->message, "not bound") != NULL) {
            fprintf(err, "error: the genuine token is not bound to the sent "
                         "nonce\n");
        }
        return fail(ctx, rc, "attest show", err);
    }
    line(out, "genuine", a->genuine);
    if (a->crt_b64 != NULL) {
        line(out, "crt", a->crt_b64);
    }
    if (a->csr_b64 != NULL) {
        line(out, "csr", a->csr_b64);
    }
    if (a->key_b64 != NULL) {
        line(out, "key", a->key_b64);
    }
    if (a->crt_b64 != NULL) {
        ehem_cert_info *ci = NULL;
        if (ehem_cert_inspect(ctx, a->crt_b64, &ci) == EHEM_OK) {
            /* Read locally, structure only: no issuer, no check. */
            line(out, "crt-serial", ci->serial);
            line(out, "crt-subject-cn", ci->subject_cn);
            fputs("crt-valid: ", out);
            hem_attest_print_ascii(out, ci->not_before, strlen(ci->not_before));
            fputs(" .. ", out);
            hem_attest_print_ascii(out, ci->not_after, strlen(ci->not_after));
            fputc('\n', out);
            ehem_cert_info_free(ci);
        } else {
            fprintf(err, "note: the crt does not read as a certificate - no "
                         "crt-* lines\n");
        }
    }
    if (a->crt_b64 == NULL && a->csr_b64 == NULL) {
        fprintf(err, "note: the device sent neither a certificate nor a CSR - "
                     "only the genuine token (a virtual HEM without its "
                     "attestation pair answers so)\n");
    }
    ehem_attestation_free(a);
    return (fflush(out) == 0 && !ferror(out)) ? HEM_ATTEST_OK
                                              : HEM_ATTEST_RUNTIME;
}

/* --- attest token (REQ-TOOL-065) ------------------------------------------ */

static bool aud_ok(const char *aud)
{
    size_t i, n;
    if (aud == NULL) {
        return false;
    }
    n = strlen(aud);
    if (n == 0 || n > 64) {
        return false;
    }
    for (i = 0; i < n; i++) {
        if (aud[i] < 0x20 || aud[i] > 0x7E) {
            return false;
        }
    }
    return true;
}

int hem_attest_token_run(ehem_ctx *ctx, const hem_attest_opts *o)
{
    FILE *out = (o->out != NULL) ? o->out : stdout;
    FILE *err = or_stderr(o->err);
    uint8_t nonce[NONCE_CAP];
    static uint8_t pop_arg[1569];
    size_t nonce_len = 0, pop_arg_len = 0, pop_cap = 0;
    bool drawn = false;
    ehem_attest_pop pop = EHEM_ATTEST_POP_NONE;
    ehem_attest_params p;
    ehem_attest_token *t = NULL;
    ehem_rc rc;
    int ret;

    if (o->aud == NULL) {
        fprintf(err, "error: 'attest token' needs --aud AUD - the verifier's "
                     "identifier\n");
        return HEM_ATTEST_USAGE;
    }
    if (!aud_ok(o->aud)) {
        fprintf(err, "error: --aud is 1..64 printable ASCII characters\n");
        return HEM_ATTEST_USAGE;
    }
    if (nonce_arg(o->nonce, nonce, &nonce_len, err) != 0) {
        return HEM_ATTEST_USAGE;
    }
    if (o->kid != NULL && !hem_tool_kid_ok(o->kid)) {
        fprintf(err, "error: KID is a key id (exactly 32 hex chars)\n");
        return HEM_ATTEST_USAGE;
    }
    if (o->kid == NULL && (o->metadata || o->pop != NULL)) {
        fprintf(err, "error: --metadata and --pop describe a key - they need "
                     "KID\n");
        return HEM_ATTEST_USAGE;
    }
    if (o->pop == NULL && o->pop_arg_path != NULL) {
        fprintf(err, "error: --pop-arg is the verifier's input of --pop ecdh "
                     "| kem | hpke\n");
        return HEM_ATTEST_USAGE;
    }
    if (o->pop != NULL) {
        if (strcmp(o->pop, "signature") == 0) {
            pop = EHEM_ATTEST_POP_SIGNATURE;
        } else if (strcmp(o->pop, "ecdh") == 0) {
            pop = EHEM_ATTEST_POP_ECDH;
            pop_cap = 70;
        } else if (strcmp(o->pop, "kem") == 0) {
            pop = EHEM_ATTEST_POP_KEM;
            pop_cap = 1568;
        } else if (strcmp(o->pop, "hpke") == 0) {
            pop = EHEM_ATTEST_POP_HPKE;
            pop_cap = 1568;
        } else {
            fprintf(err, "error: --pop is signature, ecdh, kem or hpke\n");
            return HEM_ATTEST_USAGE;
        }
        if (pop == EHEM_ATTEST_POP_SIGNATURE && o->pop_arg_path != NULL) {
            fprintf(err, "error: --pop signature takes no --pop-arg (the key "
                         "signs the canonical input)\n");
            return HEM_ATTEST_USAGE;
        }
        if (pop != EHEM_ATTEST_POP_SIGNATURE) {
            bool over = false;
            if (o->pop_arg_path == NULL) {
                fprintf(err, "error: --pop %s needs --pop-arg FILE (the "
                             "verifier's %s)\n", o->pop,
                        pop == EHEM_ATTEST_POP_ECDH
                            ? "ephemeral public key"
                            : pop == EHEM_ATTEST_POP_KEM ? "ML-KEM ciphertext"
                                                         : "HPKE enc");
                return HEM_ATTEST_USAGE;
            }
            if (hem_io_read_all(o->pop_arg_path, NULL, pop_arg, pop_cap,
                                &pop_arg_len, &over) != 0) {
                fprintf(err, "error: --pop-arg: cannot read '%s'\n",
                        o->pop_arg_path);
                return HEM_ATTEST_USAGE;
            }
            if (over || pop_arg_len == 0) {
                fprintf(err, "error: --pop-arg: --pop %s takes 1..%lu raw "
                             "bytes\n", o->pop, (unsigned long)pop_cap);
                return HEM_ATTEST_USAGE;
            }
        }
    }
    if (nonce_len == 0) {
        /* Drawn here, after every local check (a refused run draws none). */
        if (hem_tool_os_random(nonce, 32) != 0) {
            fprintf(err, "error: the host's random generator failed - pass "
                         "--nonce\n");
            return HEM_ATTEST_RUNTIME;
        }
        nonce_len = 32;
        drawn = true;
    }
    unverified_note(err, true);
    ret = connect_login(ctx, o, err);
    if (ret != 0) {
        return ret;
    }
    ehem_attest_params_init(&p);
    p.nonce = nonce;
    p.nonce_len = nonce_len;
    p.aud = o->aud;
    p.kid = o->kid;
    p.include_metadata = o->metadata;
    p.pop = pop;
    p.pop_arg = pop_arg_len > 0 ? pop_arg : NULL;
    p.pop_arg_len = pop_arg_len;
    rc = ehem_system_attest(ctx, &p, &t);
    if (rc != EHEM_OK) {
        const ehem_error *e = ehem_last_error(ctx);
        long http = (e != NULL) ? e->http_status : 0;
        ret = fail(ctx, rc, "attest token", err);
        if (rc == EHEM_ERR_ARG && http == 400) {
            fprintf(err, "the --pop method or --pop-arg does not fit the key "
                         "(method, length, an invalid point or enc), or pop "
                         "on an unknown, symmetric or public-only key\n");
        } else if (rc == EHEM_ERR_SCOPE_DENIED) {
            fprintf(err, "a token with KID needs a bearer scoped exactly "
                         "keymgmt:use:<KID> from a non-master session on an "
                         "initialised device\n");
        }
        return ret;
    }
    line(out, "jwt", t->jwt);
    line(out, "header", t->header_json);
    line(out, "payload", t->payload_json);
    if (drawn) {
        fputs("nonce: ", out);
        hem_tool_fprint_hex(out, nonce, nonce_len);
        fputc('\n', out);
    }
    ehem_attest_token_free(t);
    return (fflush(out) == 0 && !ferror(out)) ? HEM_ATTEST_OK
                                              : HEM_ATTEST_RUNTIME;
}

/* --- help paragraphs ------------------------------------------------------ */

void hem_attest_show_help(FILE *f)
{
    hem_bytes_help(f);
    fprintf(f,
        "\nWhat a verifier checks (hem-tool does NOT): the genuine token is\n"
        "<SKID>.<TS>.<SIG> (with --nonce <nonce>.<SKID>.<TS>.<SIG>); SIG is the\n"
        "raw P-256 r || s over SHA-256 of the TS text (with --nonce: of\n"
        "\"<nonce>.<SKID>.<TS>\"), checked with the crt (or csr) key; SKID is\n"
        "SHA-1 of that key (04 || X || Y). The certificate chain is the\n"
        "verifier's. A virtual HEM's material proves nothing about a secure\n"
        "element. To DER: sed -n 's/^crt: //p' | base64 -d > crt.der\n");
}

void hem_attest_token_help(FILE *f)
{
    hem_bytes_help(f);
    fprintf(f,
        "\nWhat a verifier checks (hem-tool does NOT): alg ES256, typ\n"
        "encedo-attest+jwt, the signature with the header jwk, that jwk against\n"
        "the attestation certificate (attest show), iss, its own aud and\n"
        "nonce, exp = iat + 300, the assurance (hard / soft), the pop.\n"
        "A nonce hem-tool draws proves freshness to nobody else: a verifier\n"
        "gives its own with --nonce.\n");
}
