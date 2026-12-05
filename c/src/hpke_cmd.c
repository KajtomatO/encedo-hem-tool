/*
 * hpke_cmd.c — hem-tool `hpke seal` / `hpke open` and the HPKE envelope
 * (see hpke_cmd.h).
 *
 * implements: REQ-TOOL-041, REQ-TOOL-042, REQ-TOOL-043
 *
 * Public-API-only (include/ehem/), so the same code drives the real device
 * from main() and the fake transport from the unit tests.
 */
#include "hpke_cmd.h"

#include <string.h>

#include "ehem/auth.h"
#include "ehem/keymgmt.h"

#include "bytes_arg.h"
#include "cmd_io.h"
#include "keys.h"        /* hem_tool_kid_ok, hem_tool_fprint_b64 */
#include "secret_out.h"
#include "tool_auth.h"

static FILE *or_stderr(FILE *f) { return (f != NULL) ? f : stderr; }

/* --- the envelope (REQ-TOOL-043) ------------------------------------------ */

int hem_hpke_envelope_write(FILE *f, const ehem_hpke_suite *s,
                            const uint8_t *enc, size_t enc_len,
                            const uint8_t *ct, size_t ct_len)
{
    fprintf(f, "format: " HEM_HPKE_ENVELOPE_FORMAT "\n"
               "mode: base\n"
               "suite: %04x-%04x-%04x\n"
               "kem: %s\nkdf: %s\naead: %s\nenc: ",
            (unsigned)s->kem_id, (unsigned)s->kdf_id, (unsigned)s->aead_id,
            s->kem, s->kdf, s->aead);
    hem_tool_fprint_b64(f, enc, enc_len);
    fputs("\nct: ", f);
    hem_tool_fprint_b64(f, ct, ct_len);
    fputc('\n', f);
    return (fflush(f) == 0 && !ferror(f)) ? 0 : -1;
}

/* The fields of the envelope; a bit each in `seen`. */
enum { F_MODE, F_SUITE, F_KEM, F_KDF, F_AEAD, F_ENC, F_CT, F_COUNT };
static const char *const FIELD_NAMES[F_COUNT] = {
    "mode", "suite", "kem", "kdf", "aead", "enc", "ct"
};

/* A suite name the device takes: 1..EHEM_HPKE_NAME_SIZE-1 visible ASCII. */
static int copy_name(const char *v, size_t n, char *dst)
{
    size_t i;
    if (n == 0 || n >= EHEM_HPKE_NAME_SIZE) {
        return -1;
    }
    for (i = 0; i < n; i++) {
        if (v[i] <= 0x20 || v[i] > 0x7e) {
            return -1;
        }
    }
    memcpy(dst, v, n);
    dst[n] = '\0';
    return 0;
}

/* Strict base64 of min..max bytes into dst (scratch-decoded first, so a
 * value that is too long is told apart from a malformed one). */
static int decode_field(const char *v, size_t n, uint8_t *dst, size_t min,
                        size_t max, size_t *len, const char **why,
                        const char *bad_b64, const char *bad_len)
{
    static uint8_t scratch[HEM_HPKE_ENVELOPE_MAX];
    size_t got = 0;

    if (hem_b64_decode_strict(v, n, scratch, sizeof scratch, &got) != 0) {
        *why = bad_b64;
        return -1;
    }
    if (got < min || got > max) {
        *why = bad_len;
        return -1;
    }
    memcpy(dst, scratch, got);
    *len = got;
    return 0;
}

int hem_hpke_envelope_parse(const uint8_t *text, size_t len,
                            hem_hpke_envelope *env, const char **why_out)
{
    const char *why_local = NULL;
    const char **why = (why_out != NULL) ? why_out : &why_local;
    unsigned seen = 0;
    size_t pos = 0, i, lines = 0;
    int blank = 0;

    memset(env, 0, sizeof *env);
    *why = NULL;
    if (len > HEM_HPKE_ENVELOPE_MAX) {
        *why = "longer than 8192 bytes";
        return -1;
    }
    for (i = 0; i < len; i++) {
        uint8_t c = text[i];
        if (c != '\n' && c != '\r' && (c < 0x20 || c > 0x7e)) {
            *why = "not 7-bit ASCII text";
            return -1;
        }
    }
    while (pos < len) {
        const char *line = (const char *)text + pos;
        size_t end = pos, n, f;
        const char *colon, *v;
        size_t vn;

        while (end < len && text[end] != '\n') {
            end++;
        }
        n = end - pos;
        pos = (end < len) ? end + 1 : end;
        if (n > 0 && line[n - 1] == '\r') {
            n--;                               /* CRLF */
        }
        if (memchr(line, '\r', n) != NULL) {
            *why = "a stray carriage return inside a line";
            return -1;
        }
        if (n == 0) {
            blank = 1;                         /* only trailing ones pass */
            continue;
        }
        if (blank) {
            *why = lines == 0 ? "the first line is not 'format: "
                                HEM_HPKE_ENVELOPE_FORMAT "'"
                              : "a blank line inside the envelope";
            return -1;
        }
        if (lines++ == 0) {
            static const char first[] = "format: " HEM_HPKE_ENVELOPE_FORMAT;
            if (n != sizeof first - 1 || memcmp(line, first, n) != 0) {
                *why = "the first line is not 'format: "
                       HEM_HPKE_ENVELOPE_FORMAT "'";
                return -1;
            }
            continue;
        }
        colon = memchr(line, ':', n);
        if (colon == NULL || (size_t)(colon - line) + 1 >= n ||
            colon[1] != ' ') {
            *why = "a line that is not 'name: value'";
            return -1;
        }
        v = colon + 2;
        vn = n - (size_t)(v - line);
        for (f = 0; f < F_COUNT; f++) {
            if ((size_t)(colon - line) == strlen(FIELD_NAMES[f]) &&
                memcmp(line, FIELD_NAMES[f], strlen(FIELD_NAMES[f])) == 0) {
                break;
            }
        }
        if (f == F_COUNT) {
            *why = "an unknown field (the envelope carries no info / aad)";
            return -1;
        }
        if (seen & (1u << f)) {
            *why = "a repeated field";
            return -1;
        }
        seen |= 1u << f;
        switch (f) {
        case F_MODE:
            if (vn != 4 || memcmp(v, "base", 4) != 0) {
                *why = "mode is not base (hpke open takes Base mode only)";
                return -1;
            }
            break;
        case F_KDF:
            if (copy_name(v, vn, env->kdf) != 0) {
                *why = "kdf is not a suite name";
                return -1;
            }
            break;
        case F_AEAD:
            if (copy_name(v, vn, env->aead) != 0) {
                *why = "aead is not a suite name";
                return -1;
            }
            break;
        case F_ENC:
            if (decode_field(v, vn, env->enc, 1, EHEM_HPKE_ENC_MAX,
                             &env->enc_len, why,
                             "enc is not padded standard base64",
                             "enc is not 1..1568 bytes") != 0) {
                return -1;
            }
            break;
        case F_CT:
            if (decode_field(v, vn, env->ct, EHEM_HPKE_TAG_LEN + 1,
                             EHEM_HPKE_CT_MAX, &env->ct_len, why,
                             "ct is not padded standard base64",
                             "ct is not 17..2064 bytes") != 0) {
                return -1;
            }
            break;
        default:                               /* suite, kem: informative */
            break;
        }
    }
    if (lines == 0) {
        *why = "the first line is not 'format: " HEM_HPKE_ENVELOPE_FORMAT "'";
        return -1;
    }
    for (i = F_KDF; i <= F_CT; i++) {
        if (!(seen & (1u << i))) {
            static char missing[48];
            snprintf(missing, sizeof missing, "the %s field is missing",
                     FIELD_NAMES[i]);
            *why = missing;
            return -1;
        }
    }
    return 0;
}

/* --- shared -------------------------------------------------------------- */

/* The KEM names the device knows, with the public-key lengths the SDK
 * checks (crypto.h, the HPKE suite table: Npk, and the compressed NIST
 * point). The tool checks them first so the refusal comes before any
 * request; an unknown name is sent as it is (the device judges it). */
static int kem_pub_len_ok(const char *kem, size_t n)
{
    static const struct { const char *name; size_t npk, alt; } KEMS[] = {
        { EHEM_HPKE_KEM_P256,      65,   33 },
        { EHEM_HPKE_KEM_P384,      97,   49 },
        { EHEM_HPKE_KEM_P521,      133,  67 },
        { EHEM_HPKE_KEM_X25519,    32,   0 },
        { EHEM_HPKE_KEM_X448,      56,   0 },
        { EHEM_HPKE_KEM_MLKEM512,  800,  0 },
        { EHEM_HPKE_KEM_MLKEM768,  1184, 0 },
        { EHEM_HPKE_KEM_MLKEM1024, 1568, 0 },
        { EHEM_HPKE_KEM_XWING,     1216, 0 },
    };
    size_t i;
    for (i = 0; i < sizeof KEMS / sizeof KEMS[0]; i++) {
        if (strcmp(kem, KEMS[i].name) == 0) {
            return n == KEMS[i].npk || (KEMS[i].alt != 0 && n == KEMS[i].alt);
        }
    }
    return 1;
}

/* The key families HPKE takes as a KEM key. */
static int hpke_kem_family(ehem_key_family f)
{
    switch (f) {
    case EHEM_KEY_FAMILY_SECP256R1:
    case EHEM_KEY_FAMILY_SECP384R1:
    case EHEM_KEY_FAMILY_SECP521R1:
    case EHEM_KEY_FAMILY_CURVE25519:
    case EHEM_KEY_FAMILY_CURVE448:
    case EHEM_KEY_FAMILY_MLKEM512:
    case EHEM_KEY_FAMILY_MLKEM768:
    case EHEM_KEY_FAMILY_MLKEM1024:
        return 1;
    default:
        return 0;
    }
}

/*
 * The device's 403 on a kid recipient / opener means a missing scope or a
 * key pair without mode HPKE, and the device does not say which (and the
 * virtual HEM answers 403 for a key type that is no HPKE KEM). One
 * diagnostic get per key - served by the token the operation held, no second
 * login - names the likely cause.
 */
static void hint_403(ehem_ctx *ctx, const char *kid, const char *kid2,
                     const char *verb, FILE *err)
{
    const char *kids[2];
    int said = 0;
    size_t i;

    kids[0] = kid;
    kids[1] = kid2;
    for (i = 0; i < 2; i++) {
        ehem_key_details *d = NULL;
        ehem_key_type_info info;
        if (kids[i] == NULL || ehem_key_get(ctx, kids[i], &d) != EHEM_OK) {
            continue;
        }
        if (ehem_key_type_parse(d->type, &info) == EHEM_OK) {
            if (!hpke_kem_family(info.family)) {
                fprintf(err, "key %s: type %s is no HPKE KEM (an HPKE key is "
                             "SECP256R1 / SECP384R1 / SECP521R1, CURVE25519, "
                             "CURVE448 or MLKEM512 / 768 / 1024)\n",
                        kids[i], d->type);
                said = 1;
            } else if ((info.roles & EHEM_KEY_ROLE_PKEY) &&
                       !(info.modes & EHEM_KEY_MODE_HPKE)) {
                fprintf(err, "key %s (%s) lacks mode HPKE - %s needs a key "
                             "pair created with it: hem-tool keys gen TYPE "
                             "--label L --mode HPKE\n",
                        kids[i], d->type, verb);
                said = 1;
            }
        }
        ehem_key_details_free(d);
    }
    if (!said) {
        fprintf(err, "the device refused the key: a key pair needs mode HPKE "
                     "(hem-tool keys gen TYPE --label L --mode HPKE), or the "
                     "token lacks its keymgmt:use scope\n");
    }
}

/* The local KID checks of both commands (exit 2, nothing sent). */
static int check_kids(const char *cmd, const char *kid, const char *kid2,
                      FILE *err)
{
    if (kid == NULL) {
        if (kid2 != NULL) {
            fprintf(err, "error: --x25519-kid makes an X-Wing pair with KID "
                         "(the MLKEM768 key) - give KID too\n");
            return HEM_HPKE_USAGE;
        }
        return HEM_HPKE_OK;
    }
    return hem_tool_kid_pair_check(cmd, kid, kid2, false, err) == 0
               ? HEM_HPKE_OK : HEM_HPKE_USAGE;
}

static int check_name(const char *opt, const char *v, FILE *err)
{
    if (v != NULL && v[0] == '\0') {
        fprintf(err, "error: %s needs a name\n", opt);
        return HEM_HPKE_USAGE;
    }
    return HEM_HPKE_OK;
}

/* The firmware check, then the login (both after every local check). */
static int connect_and_login(ehem_ctx *ctx, bool check_fw,
                             const char *passphrase, bool mobile, FILE *err)
{
    ehem_rc rc;
    {
        int fw = hem_tool_firmware_gate(ctx, check_fw, passphrase, mobile,
                                        err);
        if (fw != 0) {
            return fw;
        }
    }
    rc = hem_tool_login(ctx, passphrase, mobile, err);
    if (rc != EHEM_OK) {
        return hem_tool_login_exit(rc, HEM_HPKE_USAGE, HEM_HPKE_RUNTIME);
    }
    return HEM_HPKE_OK;
}

/* --- hpke seal (REQ-TOOL-041) --------------------------------------------- */

int hem_hpke_seal_run(ehem_ctx *ctx, const hem_hpke_seal_opts *o)
{
    FILE *out = (o->out != NULL) ? o->out : stdout;
    FILE *err = or_stderr(o->err);
    static uint8_t msg[EHEM_HPKE_MSG_MAX];
    static uint8_t pub[EHEM_HPKE_PUBKEY_MAX];
    uint8_t info[EHEM_HPKE_INFO_MAX], aad[EHEM_HPKE_AAD_MAX];
    size_t msg_len = 0, pub_len = 0, info_len = 0, aad_len = 0;
    bool over = false;
    ehem_hpke_params p;
    ehem_hpke_sealed *s = NULL;
    ehem_rc rc;
    int ret;

    /* The recipient: exactly one of KID and --peer-pub. */
    if (o->kid == NULL && o->peer_pub == NULL) {
        fprintf(err, "error: 'hpke seal' needs a recipient: KID (a device "
                     "key) or --peer-pub FILE --kem KEM\n");
        return HEM_HPKE_USAGE;
    }
    if (o->kid != NULL && o->peer_pub != NULL) {
        fprintf(err, "error: 'hpke seal' takes ONE recipient: KID or "
                     "--peer-pub, not both\n");
        return HEM_HPKE_USAGE;
    }
    if (o->kid != NULL && o->kem != NULL) {
        fprintf(err, "error: --kem names the KEM of --peer-pub - a device "
                     "key's type decides it\n");
        return HEM_HPKE_USAGE;
    }
    if (o->peer_pub != NULL && o->kem == NULL) {
        fprintf(err, "error: --peer-pub needs --kem KEM (DHKEM-P256, "
                     "DHKEM-P384, DHKEM-P521, DHKEM-X25519, DHKEM-X448, "
                     "MLKEM512, MLKEM768, MLKEM1024, X-Wing)\n");
        return HEM_HPKE_USAGE;
    }
    ret = check_kids("hpke seal", o->kid, o->x25519_kid, err);
    if (ret != HEM_HPKE_OK) {
        return ret;
    }
    if (o->out_path != NULL && (o->enc_out != NULL || o->ct_out != NULL)) {
        fprintf(err, "error: --out writes the envelope; --enc-out / --ct-out "
                     "the raw values - not both\n");
        return HEM_HPKE_USAGE;
    }
    if ((o->enc_out != NULL) != (o->ct_out != NULL)) {
        fprintf(err, "error: --enc-out and --ct-out go together (the "
                     "receiver needs both)\n");
        return HEM_HPKE_USAGE;
    }
    if (o->enc_out != NULL && hem_io_same_path(o->enc_out, o->ct_out)) {
        fprintf(err, "error: --enc-out and --ct-out name the same file - "
                     "the receiver needs both values\n");
        return HEM_HPKE_USAGE;
    }
    if (check_name("--kem", o->kem, err) != HEM_HPKE_OK ||
        check_name("--kdf", o->kdf, err) != HEM_HPKE_OK ||
        check_name("--aead", o->aead, err) != HEM_HPKE_OK) {
        return HEM_HPKE_USAGE;
    }
    if (hem_bytes_option("--info", o->info, info, sizeof info, &info_len,
                         err) != 0 ||
        hem_bytes_option("--aad", o->aad, aad, sizeof aad, &aad_len,
                         err) != 0) {
        return HEM_HPKE_USAGE;
    }
    if (o->peer_pub != NULL) {
        if (hem_io_read_all(o->peer_pub, NULL, pub, sizeof pub, &pub_len,
                            &over) != 0) {
            fprintf(err, "error: --peer-pub %s: cannot read the file\n",
                    o->peer_pub);
            return HEM_HPKE_USAGE;
        }
        if (pub_len == 0 || over) {
            fprintf(err, "error: --peer-pub %s: a public key is 1..%d bytes\n",
                    o->peer_pub, EHEM_HPKE_PUBKEY_MAX);
            return HEM_HPKE_USAGE;
        }
        if (!kem_pub_len_ok(o->kem, pub_len)) {
            fprintf(err, "error: --peer-pub %s: %lu bytes is not a %s public "
                         "key\n", o->peer_pub, (unsigned long)pub_len, o->kem);
            return HEM_HPKE_USAGE;
        }
    }
    /* The output paths first: no message is read for a run that cannot
     * write its result. */
    if ((o->out_path != NULL &&
         hem_io_out_check("--out", o->out_path, err) != 0) ||
        (o->enc_out != NULL &&
         hem_io_out_check("--enc-out", o->enc_out, err) != 0) ||
        (o->ct_out != NULL &&
         hem_io_out_check("--ct-out", o->ct_out, err) != 0)) {
        return HEM_HPKE_USAGE;
    }
    /* The message: --in FILE or stdin, never the command line. It may be a
     * data key: every return below until the seal wipes it. */
    if (hem_io_read_all(o->in_path, o->in, msg, sizeof msg, &msg_len,
                        &over) != 0) {
        hem_tool_wipe(msg, sizeof msg);
        fprintf(err, "error: cannot read '%s'\n",
                o->in_path != NULL ? o->in_path : "stdin");
        return HEM_HPKE_USAGE;
    }
    if (msg_len == 0) {
        fprintf(err, "error: empty message - HPKE seals 1..%d bytes\n",
                EHEM_HPKE_MSG_MAX);
        return HEM_HPKE_USAGE;
    }
    if (over) {
        hem_tool_wipe(msg, sizeof msg);
        fprintf(err, "error: the message exceeds the device cap of %d bytes "
                     "(seal a data key instead)\n", EHEM_HPKE_MSG_MAX);
        return HEM_HPKE_USAGE;
    }

    ret = connect_and_login(ctx, o->check_firmware, o->passphrase, o->mobile,
                            err);
    if (ret != HEM_HPKE_OK) {
        hem_tool_wipe(msg, msg_len);
        return ret;
    }

    ehem_hpke_params_init(&p);
    p.kid = o->kid;
    p.ext_kid = o->x25519_kid;
    if (o->peer_pub != NULL) {
        p.pubkey = pub;
        p.pubkey_len = pub_len;
        p.kem = o->kem;
    }
    p.kdf = o->kdf;
    p.aead = o->aead;
    p.info = info_len > 0 ? info : NULL;
    p.info_len = info_len;
    p.aad = aad_len > 0 ? aad : NULL;
    p.aad_len = aad_len;
    rc = ehem_hpke_seal(ctx, &p, msg, msg_len, &s);
    hem_tool_wipe(msg, msg_len);
    if (rc == EHEM_ERR_NOT_FOUND) {
        fprintf(err, "error: key not found: %s%s%s\n", o->kid,
                o->x25519_kid != NULL ? " or " : "",
                o->x25519_kid != NULL ? o->x25519_kid : "");
        return HEM_HPKE_RUNTIME;
    }
    if (rc == EHEM_ERR_SCOPE_DENIED && o->kid != NULL) {
        hem_tool_report(err, ctx, rc, "hpke seal");
        hint_403(ctx, o->kid, o->x25519_kid, "hpke seal to a key pair", err);
        return HEM_HPKE_RUNTIME;
    }
    if (rc != EHEM_OK) {
        hem_tool_report(err, ctx, rc, "hpke seal");
        return hem_tool_fail_exit(ctx, rc, err, HEM_HPKE_USAGE,
                                  HEM_HPKE_RUNTIME);
    }

    ret = HEM_HPKE_OK;
    if (o->enc_out != NULL) {
        if (hem_io_write_file("--enc-out", o->enc_out, s->enc, s->enc_len,
                              err) != 0 ||
            hem_io_write_file("--ct-out", o->ct_out, s->ct, s->ct_len,
                              err) != 0) {
            ret = HEM_HPKE_RUNTIME;
        } else {
            fprintf(err, "note: suite %04x-%04x-%04x (%s, %s, %s); enc %lu "
                         "bytes, ct %lu bytes\n",
                    (unsigned)s->suite.kem_id, (unsigned)s->suite.kdf_id,
                    (unsigned)s->suite.aead_id, s->suite.kem, s->suite.kdf,
                    s->suite.aead, (unsigned long)s->enc_len,
                    (unsigned long)s->ct_len);
        }
    } else if (o->out_path != NULL) {
        FILE *f = fopen(o->out_path, "wb");
        int bad = (f == NULL);
        if (f != NULL) {
            bad = hem_hpke_envelope_write(f, &s->suite, s->enc, s->enc_len,
                                          s->ct, s->ct_len) != 0;
            bad |= (fclose(f) != 0);
        }
        if (bad) {
            fprintf(err, "error: --out %s: the write failed\n", o->out_path);
            ret = HEM_HPKE_RUNTIME;
        }
    } else if (hem_hpke_envelope_write(out, &s->suite, s->enc, s->enc_len,
                                       s->ct, s->ct_len) != 0) {
        fprintf(err, "error: writing the envelope failed\n");
        ret = HEM_HPKE_RUNTIME;
    }
    ehem_hpke_sealed_free(s);
    return ret;
}

/* --- hpke open (REQ-TOOL-042) --------------------------------------------- */

int hem_hpke_open_run(ehem_ctx *ctx, const hem_hpke_open_opts *o)
{
    FILE *out = (o->out != NULL) ? o->out : stdout;
    FILE *err = or_stderr(o->err);
    static uint8_t text[HEM_HPKE_ENVELOPE_MAX];
    static hem_hpke_envelope env;
    uint8_t info[EHEM_HPKE_INFO_MAX], aad[EHEM_HPKE_AAD_MAX];
    size_t info_len = 0, aad_len = 0, text_len = 0;
    bool raw = (o->enc_path != NULL || o->ct_path != NULL);
    bool over = false;
    const char *why = NULL;
    ehem_hpke_params p;
    ehem_hpke_opened *op = NULL;
    ehem_rc rc;
    int ret;

    if (o->kid == NULL) {
        fprintf(err, "error: 'hpke open' needs KID - the device key (created "
                     "with mode HPKE) that opens the message\n");
        return HEM_HPKE_USAGE;
    }
    ret = check_kids("hpke open", o->kid, o->x25519_kid, err);
    if (ret != HEM_HPKE_OK) {
        return ret;
    }
    if (raw && o->in_path != NULL) {
        fprintf(err, "error: --in reads an envelope; --enc / --ct the raw "
                     "values of a foreign sealer - not both\n");
        return HEM_HPKE_USAGE;
    }
    if (raw && (o->enc_path == NULL || o->ct_path == NULL)) {
        fprintf(err, "error: --enc and --ct go together\n");
        return HEM_HPKE_USAGE;
    }
    if (!raw && (o->kdf != NULL || o->aead != NULL)) {
        fprintf(err, "error: --kdf / --aead go with --enc / --ct - an "
                     "envelope names its own kdf and aead\n");
        return HEM_HPKE_USAGE;
    }
    if (check_name("--kdf", o->kdf, err) != HEM_HPKE_OK ||
        check_name("--aead", o->aead, err) != HEM_HPKE_OK) {
        return HEM_HPKE_USAGE;
    }
    if (o->out_path != NULL &&
        hem_secret_path_check("--out", o->out_path, err) != 0) {
        return HEM_HPKE_USAGE;
    }
    if (hem_bytes_option("--info", o->info, info, sizeof info, &info_len,
                         err) != 0 ||
        hem_bytes_option("--aad", o->aad, aad, sizeof aad, &aad_len,
                         err) != 0) {
        return HEM_HPKE_USAGE;
    }

    memset(&env, 0, sizeof env);
    if (raw) {
        if (hem_io_read_all(o->enc_path, NULL, env.enc, sizeof env.enc,
                            &env.enc_len, &over) != 0) {
            fprintf(err, "error: --enc %s: cannot read the file\n",
                    o->enc_path);
            return HEM_HPKE_USAGE;
        }
        if (env.enc_len == 0 || over) {
            fprintf(err, "error: --enc %s: an enc is 1..%d bytes\n",
                    o->enc_path, EHEM_HPKE_ENC_MAX);
            return HEM_HPKE_USAGE;
        }
        if (hem_io_read_all(o->ct_path, NULL, env.ct, sizeof env.ct,
                            &env.ct_len, &over) != 0) {
            fprintf(err, "error: --ct %s: cannot read the file\n", o->ct_path);
            return HEM_HPKE_USAGE;
        }
        if (env.ct_len <= EHEM_HPKE_TAG_LEN || over) {
            fprintf(err, "error: --ct %s: a ciphertext (with its 16-byte "
                         "tag) is %d..%d bytes\n", o->ct_path,
                    EHEM_HPKE_TAG_LEN + 1, EHEM_HPKE_CT_MAX);
            return HEM_HPKE_USAGE;
        }
    } else {
        if (hem_io_read_all(o->in_path, o->in, text, sizeof text, &text_len,
                            &over) != 0) {
            fprintf(err, "error: cannot read '%s'\n",
                    o->in_path != NULL ? o->in_path : "stdin");
            return HEM_HPKE_USAGE;
        }
        if (over || hem_hpke_envelope_parse(text, text_len, &env,
                                            &why) != 0) {
            fprintf(err, "error: the envelope is refused: %s\n",
                    over ? "longer than 8192 bytes" : why);
            return HEM_HPKE_USAGE;
        }
    }

    ret = connect_and_login(ctx, o->check_firmware, o->passphrase, o->mobile,
                            err);
    if (ret != HEM_HPKE_OK) {
        return ret;
    }

    ehem_hpke_params_init(&p);
    p.kid = o->kid;
    p.ext_kid = o->x25519_kid;
    p.kdf = raw ? o->kdf : env.kdf;
    p.aead = raw ? o->aead : env.aead;
    p.info = info_len > 0 ? info : NULL;
    p.info_len = info_len;
    p.aad = aad_len > 0 ? aad : NULL;
    p.aad_len = aad_len;
    rc = ehem_hpke_open(ctx, &p, env.enc, env.enc_len, env.ct, env.ct_len,
                        &op);
    if (rc == EHEM_ERR_DEVICE && ehem_last_error(ctx) != NULL &&
        ehem_last_error(ctx)->http_status == 406) {
        fprintf(err, "error: the message did not open - the ciphertext, enc, "
                     "info, aad, kdf / aead or the key differ from the "
                     "sealing side\n");
        return HEM_HPKE_OPEN_NOT_OPENED;
    }
    if (rc == EHEM_ERR_NOT_FOUND) {
        fprintf(err, "error: key not found: %s%s%s\n", o->kid,
                o->x25519_kid != NULL ? " or " : "",
                o->x25519_kid != NULL ? o->x25519_kid : "");
        return HEM_HPKE_RUNTIME;
    }
    if (rc == EHEM_ERR_SCOPE_DENIED) {
        hem_tool_report(err, ctx, rc, "hpke open");
        hint_403(ctx, o->kid, o->x25519_kid, "hpke open", err);
        return HEM_HPKE_RUNTIME;
    }
    if (rc != EHEM_OK) {
        hem_tool_report(err, ctx, rc, "hpke open");
        return hem_tool_fail_exit(ctx, rc, err, HEM_HPKE_USAGE,
                                  HEM_HPKE_RUNTIME);
    }

    /* implements: REQ-TOOL-038 - the plaintext is a secret output. */
    if (o->out_path != NULL) {
        /* After the device answered: a failed write is a runtime failure,
         * never a usage exit (REQ-TOOL-037). */
        ret = hem_secret_write_file("--out", o->out_path, op->plaintext,
                                    op->plaintext_len, err) != 0
                  ? HEM_HPKE_RUNTIME : HEM_HPKE_OK;
    } else {
        ret = hem_secret_write_stdout(out, err, "the plaintext", "--out",
                                      op->plaintext, op->plaintext_len,
                                      HEM_SECRET_RAW) != 0
                  ? HEM_HPKE_RUNTIME : HEM_HPKE_OK;
    }
    ehem_hpke_opened_free(op);   /* zeroizes the plaintext */
    return ret;
}
