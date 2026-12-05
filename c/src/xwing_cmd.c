/*
 * xwing_cmd.c — hem-tool `xwing pub` / `xwing encaps` / `xwing decaps` (see
 * xwing_cmd.h).
 *
 * implements: REQ-TOOL-044, REQ-TOOL-045, REQ-TOOL-046
 *
 * Public-API-only (include/ehem/), so the same code drives the real device
 * from main() and the fake transport from the unit tests.
 */
#include "xwing_cmd.h"

#include <stdint.h>
#include <string.h>

#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#endif

#include "ehem/auth.h"
#include "ehem/crypto.h"
#include "ehem/keymgmt.h"

#include "bytes_arg.h"   /* hem_b64_decode_strict */
#include "cmd_io.h"
#include "keys.h"        /* hem_tool_fprint_b64 / _hex */
#include "secret_out.h"
#include "tool_auth.h"

static FILE *or_stderr(FILE *f) { return (f != NULL) ? f : stderr; }

/* The ML-KEM-768 encapsulation key and the X25519 public key. */
#define XWING_PK_M_LEN 1184u
#define XWING_PK_X_LEN 32u

/* The local checks shared by the three commands: the pair, then the
 * firmware check and the login (after every local refusal). */
static int login(ehem_ctx *ctx, const hem_xwing_opts *o, FILE *err)
{
    ehem_rc rc;
    {
        int fw = hem_tool_firmware_gate(ctx, o->check_firmware,
                                        o->passphrase, o->mobile, err);
        if (fw != 0) {
            return fw;
        }
    }
    rc = hem_tool_login(ctx, o->passphrase, o->mobile, err);
    if (rc != EHEM_OK) {
        return hem_tool_login_exit(rc, HEM_XWING_USAGE, HEM_XWING_RUNTIME);
    }
    return HEM_XWING_OK;
}

/* A failed X-Wing operation: 404 names both keys, everything else is the
 * common report and exit (a device 400 is 1, a 409 16). */
static int op_failed(ehem_ctx *ctx, ehem_rc rc, const hem_xwing_opts *o,
                     const char *what, FILE *err)
{
    if (rc == EHEM_ERR_NOT_FOUND) {
        fprintf(err, "error: key not found: %s or %s\n", o->kid,
                o->x25519_kid);
        return HEM_XWING_RUNTIME;
    }
    hem_tool_report(err, ctx, rc, what);
    return hem_tool_fail_exit(ctx, rc, err, HEM_XWING_USAGE,
                              HEM_XWING_RUNTIME);
}

/* --- xwing pub (REQ-TOOL-044) --------------------------------------------- */

/* Read one key of the pair and check its family and public-key length.
 * Returns 0 (*d set) or an exit code after one message. */
static int get_half(ehem_ctx *ctx, const char *kid, ehem_key_family want,
                    size_t want_len, const char *want_name,
                    ehem_key_details **d, ehem_key_type_info *info, FILE *err)
{
    ehem_rc rc = ehem_key_get(ctx, kid, d);
    if (rc == EHEM_ERR_NOT_FOUND) {
        fprintf(err, "error: key not found: %s\n", kid);
        return HEM_XWING_RUNTIME;
    }
    if (rc != EHEM_OK) {
        hem_tool_report(err, ctx, rc, "xwing pub (key get)");
        return hem_tool_fail_exit(ctx, rc, err, HEM_XWING_USAGE,
                                  HEM_XWING_RUNTIME);
    }
    (void)ehem_key_type_parse((*d)->type, info);
    if (info->family != want || (*d)->pubkey == NULL ||
        (*d)->pubkey_len != want_len) {
        fprintf(err, "error: key %s has type %s%s - X-Wing needs a %s key "
                     "with a %lu-byte public key here\n",
                kid, (*d)->type,
                (*d)->pubkey == NULL ? " without a public key" : "",
                want_name, (unsigned long)want_len);
        ehem_key_details_free(*d);
        *d = NULL;
        return HEM_XWING_RUNTIME;
    }
    return HEM_XWING_OK;
}

int hem_xwing_pub_run(ehem_ctx *ctx, const hem_xwing_opts *o)
{
    FILE *out = (o->out != NULL) ? o->out : stdout;
    FILE *err = or_stderr(o->err);
    ehem_key_details *m = NULL, *x = NULL;
    ehem_key_type_info mi, xi;
    uint8_t pk[EHEM_XWING_PUBKEY_LEN];
    char scopes[2 * (12 + 32) + 2];
    int ret;

    if (hem_tool_kid_pair_check("xwing pub", o->kid, o->x25519_kid, true,
                                err) != 0) {
        return HEM_XWING_USAGE;
    }
    if (o->hex && o->raw) {
        fprintf(err, "error: --hex and --raw are mutually exclusive\n");
        return HEM_XWING_USAGE;
    }
    ret = login(ctx, o, err);
    if (ret != HEM_XWING_OK) {
        return ret;
    }
    /* implements: REQ-TOOL-033 - both reads under ONE bearer for the two
     * per-key scopes (one login, or one push). The KIDs as typed: the
     * device compares each scope case-sensitively with the KID. */
    snprintf(scopes, sizeof scopes, "keymgmt:use:%s keymgmt:use:%s", o->kid,
             o->x25519_kid);
    ret = hem_tool_prefetch(ctx, scopes, err, HEM_XWING_RUNTIME);
    if (ret != 0) {
        return ret;
    }
    ret = get_half(ctx, o->kid, EHEM_KEY_FAMILY_MLKEM768, XWING_PK_M_LEN,
                   "MLKEM768", &m, &mi, err);
    if (ret != HEM_XWING_OK) {
        return ret;
    }
    ret = get_half(ctx, o->x25519_kid, EHEM_KEY_FAMILY_CURVE25519,
                   XWING_PK_X_LEN, "CURVE25519", &x, &xi, err);
    if (ret != HEM_XWING_OK) {
        ehem_key_details_free(m);
        return ret;
    }
    memcpy(pk, m->pubkey, XWING_PK_M_LEN);
    memcpy(pk + XWING_PK_M_LEN, x->pubkey, XWING_PK_X_LEN);

    /* What the pair serves, from its modes (one note on stderr). */
    if (!(mi.modes & EHEM_KEY_MODE_HPKE) && (xi.modes & EHEM_KEY_MODE_ECDH)) {
        fprintf(err, "note: this pair serves xwing encaps / decaps\n");
    } else if ((mi.modes & EHEM_KEY_MODE_HPKE) &&
               (xi.modes & EHEM_KEY_MODE_HPKE)) {
        fprintf(err, "note: this pair serves hpke seal / open "
                     "--x25519-kid\n");
    } else {
        fprintf(err, "note: the modes of this pair (%s, %s) serve neither "
                     "xwing encaps / decaps nor hpke --x25519-kid\n",
                m->type, x->type);
    }
    ehem_key_details_free(m);
    ehem_key_details_free(x);

    if (o->raw) {
#ifdef _WIN32
        _setmode(_fileno(out), _O_BINARY);
#endif
        fwrite(pk, 1, sizeof pk, out);
    } else if (o->hex) {
        hem_tool_fprint_hex(out, pk, sizeof pk);
        fputc('\n', out);
    } else {
        hem_tool_fprint_b64(out, pk, sizeof pk);
        fputc('\n', out);
    }
    return (fflush(out) == 0 && !ferror(out)) ? HEM_XWING_OK
                                              : HEM_XWING_RUNTIME;
}

/* --- xwing encaps (REQ-TOOL-045) ------------------------------------------ */

int hem_xwing_encaps_run(ehem_ctx *ctx, const hem_xwing_opts *o)
{
    FILE *out = (o->out != NULL) ? o->out : stdout;
    FILE *err = or_stderr(o->err);
    ehem_mlkem_encaps_result *r = NULL;
    hem_secret_enc enc = o->hex ? HEM_SECRET_HEX : HEM_SECRET_B64;
    ehem_rc rc;
    int ret;

    if (hem_tool_kid_pair_check("xwing encaps", o->kid, o->x25519_kid, true,
                                err) != 0) {
        return HEM_XWING_USAGE;
    }
    if (o->ss_out != NULL &&
        hem_secret_path_check("--ss-out", o->ss_out, err) != 0) {
        return HEM_XWING_USAGE;
    }
    if (o->ct_out != NULL && hem_io_same_path(o->ct_out, o->ss_out)) {
        fprintf(err, "error: --ct-out and --ss-out name the same file\n");
        return HEM_XWING_USAGE;
    }
    if (o->ct_out != NULL && hem_io_out_check("--ct-out", o->ct_out, err) != 0) {
        return HEM_XWING_USAGE;
    }
    ret = login(ctx, o, err);
    if (ret != HEM_XWING_OK) {
        return ret;
    }
    /* The SDK declares the pair's scope set itself: one acquisition. */
    rc = ehem_xwing_encaps(ctx, o->kid, o->x25519_kid, &r);
    if (rc != EHEM_OK) {
        return op_failed(ctx, rc, o, "xwing encaps", err);
    }

    ret = HEM_XWING_OK;
    if (o->ct_out != NULL) {
        ret = hem_io_write_file("--ct-out", o->ct_out, r->ct, r->ct_len, err);
    } else {
        fputs("ct: ", out);
        if (o->hex) {
            hem_tool_fprint_hex(out, r->ct, r->ct_len);
        } else {
            hem_tool_fprint_b64(out, r->ct, r->ct_len);
        }
        fputc('\n', out);
    }
    if (ret == HEM_XWING_OK) {
        /* implements: REQ-TOOL-038 - the shared secret is a secret output. */
        if (o->ss_out != NULL) {
            /* After the request: a failed write is runtime, not usage. */
            ret = hem_secret_write_file("--ss-out", o->ss_out, r->ss,
                                        sizeof r->ss, err) != 0
                      ? HEM_XWING_RUNTIME : HEM_XWING_OK;
        } else if (hem_secret_write_labeled(out, err, "the shared secret",
                                            "--ss-out", "ss: ", r->ss,
                                            sizeof r->ss, enc) != 0) {
            ret = HEM_XWING_RUNTIME;
        }
    }
    ehem_mlkem_encaps_result_free(r);   /* zeroizes ss */
    if (ret == HEM_XWING_OK && (fflush(out) != 0 || ferror(out))) {
        ret = HEM_XWING_RUNTIME;
    }
    return ret;
}

/* --- xwing decaps (REQ-TOOL-046) ------------------------------------------ */

static int is_space(uint8_t c)
{
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' ||
           c == '\f';
}

/* The ciphertext as read: exactly 1120 raw bytes, or the padded base64 of
 * 1120 bytes with surrounding whitespace. Returns 0 (ct filled) or -1. */
static int ct_from_input(const uint8_t *in, size_t n,
                         uint8_t ct[EHEM_XWING_CT_LEN])
{
    size_t a = 0, b = n, got = 0;
    static uint8_t scratch[2048];

    if (n == EHEM_XWING_CT_LEN) {
        memcpy(ct, in, n);
        return 0;
    }
    while (a < b && is_space(in[a])) {
        a++;
    }
    while (b > a && is_space(in[b - 1])) {
        b--;
    }
    if (hem_b64_decode_strict((const char *)in + a, b - a, scratch,
                              sizeof scratch, &got) != 0 ||
        got != EHEM_XWING_CT_LEN) {
        return -1;
    }
    memcpy(ct, scratch, got);
    return 0;
}

int hem_xwing_decaps_run(ehem_ctx *ctx, const hem_xwing_opts *o)
{
    FILE *out = (o->out != NULL) ? o->out : stdout;
    FILE *err = or_stderr(o->err);
    static uint8_t in[2048];
    uint8_t ct[EHEM_XWING_CT_LEN];
    size_t in_len = 0;
    bool over = false;
    ehem_mlkem_secret *s = NULL;
    ehem_rc rc;
    int ret, outs;

    if (hem_tool_kid_pair_check("xwing decaps", o->kid, o->x25519_kid, true,
                                err) != 0) {
        return HEM_XWING_USAGE;
    }
    outs = (o->out_path != NULL) + (o->hex ? 1 : 0) + (o->raw ? 1 : 0);
    if (outs > 1) {
        fprintf(err, "error: --out, --hex and --raw are mutually exclusive\n");
        return HEM_XWING_USAGE;
    }
    if (o->out_path != NULL &&
        hem_secret_path_check("--out", o->out_path, err) != 0) {
        return HEM_XWING_USAGE;
    }
    /* The ciphertext: --in FILE or stdin, never the command line. */
    if (hem_io_read_all(o->in_path, o->in, in, sizeof in, &in_len,
                        &over) != 0) {
        fprintf(err, "error: cannot read '%s'\n",
                o->in_path != NULL ? o->in_path : "stdin");
        return HEM_XWING_USAGE;
    }
    if (over || ct_from_input(in, in_len, ct) != 0) {
        fprintf(err, "error: an X-Wing ciphertext is %d raw bytes or their "
                     "padded base64 (the forms xwing encaps writes)\n",
                EHEM_XWING_CT_LEN);
        return HEM_XWING_USAGE;
    }
    ret = login(ctx, o, err);
    if (ret != HEM_XWING_OK) {
        return ret;
    }
    rc = ehem_xwing_decaps(ctx, o->kid, o->x25519_kid, ct, sizeof ct, &s);
    if (rc != EHEM_OK) {
        return op_failed(ctx, rc, o, "xwing decaps", err);
    }
    /* implements: REQ-TOOL-038 - the shared secret is a secret output. */
    if (o->out_path != NULL) {
        ret = hem_secret_write_file("--out", o->out_path, s->ss, sizeof s->ss,
                                    err) != 0
                  ? HEM_XWING_RUNTIME : HEM_XWING_OK;
    } else {
        ret = hem_secret_write_stdout(out, err, "the shared secret", "--out",
                                      s->ss, sizeof s->ss,
                                      o->raw ? HEM_SECRET_RAW
                                             : (o->hex ? HEM_SECRET_HEX
                                                       : HEM_SECRET_B64)) != 0
                  ? HEM_XWING_RUNTIME : HEM_XWING_OK;
    }
    ehem_mlkem_secret_free(s);   /* zeroizes ss */
    return ret;
}
