/*
 * cipher_cmd.c - hem-tool `cipher encrypt|decrypt|wrap|unwrap` and the cipher
 * envelope (see cipher_cmd.h).
 *
 * implements: REQ-TOOL-059, REQ-TOOL-060, REQ-TOOL-061, REQ-TOOL-062,
 *             REQ-TOOL-063
 *
 * Public-API-only (include/ehem/), so the same code drives the real device
 * from main() and the fake transport from the unit tests.
 */
#include "cipher_cmd.h"

#include <string.h>

#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#endif

#include "ehem/auth.h"

#include "bytes_arg.h"
#include "cmd_io.h"
#include "ecdh_cmd.h"    /* hem_ecdh_peer_args */
#include "keys.h"        /* hem_tool_kid_ok, hem_tool_fprint_b64 / hex */
#include "secret_out.h"
#include "tool_auth.h"

static FILE *or_stderr(FILE *f) { return (f != NULL) ? f : stderr; }

/* --- selectors ------------------------------------------------------------ */

int hem_cipher_kind(const char *alg)
{
    static const struct { const char *name; int kind; } ALGS[] = {
        { EHEM_CIPHER_ALG_AES128_CBC,        HEM_CIPHER_KIND_CBC },
        { EHEM_CIPHER_ALG_AES192_CBC,        HEM_CIPHER_KIND_CBC },
        { EHEM_CIPHER_ALG_AES256_CBC,        HEM_CIPHER_KIND_CBC },
        { EHEM_CIPHER_ALG_AES128_GCM,        HEM_CIPHER_KIND_GCM },
        { EHEM_CIPHER_ALG_AES192_GCM,        HEM_CIPHER_KIND_GCM },
        { EHEM_CIPHER_ALG_AES256_GCM,        HEM_CIPHER_KIND_GCM },
        { EHEM_CIPHER_ALG_CHACHA20_POLY1305, HEM_CIPHER_KIND_CHACHA },
    };
    size_t i;
    for (i = 0; alg != NULL && i < sizeof ALGS / sizeof ALGS[0]; i++) {
        if (strcmp(alg, ALGS[i].name) == 0) {
            return ALGS[i].kind;
        }
    }
    return 0;
}

/* The IV lengths a cipher takes (SDK crypto.h ehem_decrypt): CBC 16; GCM 12,
 * or 16 for older ciphertexts; ChaCha20-Poly1305 12. */
static bool iv_len_ok(int kind, size_t n)
{
    switch (kind) {
    case HEM_CIPHER_KIND_CBC:    return n == EHEM_CIPHER_CBC_IV_LEN;
    case HEM_CIPHER_KIND_GCM:    return n == EHEM_CIPHER_GCM_IV_LEN || n == 16;
    case HEM_CIPHER_KIND_CHACHA: return n == EHEM_CIPHER_CHACHA_NONCE_LEN;
    default:                     return false;
    }
}

#define ALG_LIST "AES128-CBC, AES192-CBC, AES256-CBC, AES128-GCM, " \
                 "AES192-GCM, AES256-GCM or CHACHA20-POLY1305"

static bool kek_ok(const char *alg)
{
    return alg == NULL || strcmp(alg, "AES128") == 0 ||
           strcmp(alg, "AES192") == 0 || strcmp(alg, "AES256") == 0;
}

/* --- the envelope (REQ-TOOL-061) ------------------------------------------ */

int hem_cipher_envelope_write(FILE *f, const char *alg,
                              const uint8_t *iv, size_t iv_len,
                              const uint8_t *tag, size_t tag_len,
                              const uint8_t *ct, size_t ct_len)
{
    fprintf(f, "format: " HEM_CIPHER_ENVELOPE_FORMAT "\nalg: %s\niv: ", alg);
    hem_tool_fprint_b64(f, iv, iv_len);
    if (tag_len > 0) {
        fputs("\ntag: ", f);
        hem_tool_fprint_b64(f, tag, tag_len);
    }
    fputs("\nct: ", f);
    hem_tool_fprint_b64(f, ct, ct_len);
    fputc('\n', f);
    return (fflush(f) == 0 && !ferror(f)) ? 0 : -1;
}

enum { F_ALG, F_IV, F_TAG, F_CT, F_COUNT };
static const char *const FIELD_NAMES[F_COUNT] = { "alg", "iv", "tag", "ct" };

static const char FIRST_LINE_WHY[] =
    "the first line is not 'format: " HEM_CIPHER_ENVELOPE_FORMAT "'";

/* Strict base64 of at most max bytes into dst (scratch-decoded first, so a
 * value that is too long is told apart from a malformed one). */
static int decode_field(const char *v, size_t n, uint8_t *dst, size_t max,
                        size_t *len, const char **why, const char *bad_b64,
                        const char *bad_len)
{
    static uint8_t scratch[HEM_CIPHER_ENVELOPE_MAX];
    size_t got = 0;

    if (hem_b64_decode_strict(v, n, scratch, sizeof scratch, &got) != 0) {
        *why = bad_b64;
        return -1;
    }
    if (got > max) {
        *why = bad_len;
        return -1;
    }
    memcpy(dst, scratch, got);
    *len = got;
    return 0;
}

int hem_cipher_envelope_parse(const uint8_t *text, size_t len,
                              hem_cipher_envelope *env, const char **why_out)
{
    const char *why_local = NULL;
    const char **why = (why_out != NULL) ? why_out : &why_local;
    unsigned seen = 0;
    size_t pos = 0, i, lines = 0;
    int blank = 0, kind;

    memset(env, 0, sizeof *env);
    *why = NULL;
    if (len > HEM_CIPHER_ENVELOPE_MAX) {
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
            *why = lines == 0 ? FIRST_LINE_WHY
                              : "a blank line inside the envelope";
            return -1;
        }
        if (lines++ == 0) {
            static const char first[] = "format: " HEM_CIPHER_ENVELOPE_FORMAT;
            if (n != sizeof first - 1 || memcmp(line, first, n) != 0) {
                *why = FIRST_LINE_WHY;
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
            *why = "an unknown field (the envelope carries no key, peer, "
                   "context, salt or aad)";
            return -1;
        }
        if (seen & (1u << f)) {
            *why = "a repeated field";
            return -1;
        }
        seen |= 1u << f;
        switch (f) {
        case F_ALG:
            if (vn >= sizeof env->alg) {
                *why = "alg is not one of the seven cipher selectors";
                return -1;
            }
            memcpy(env->alg, v, vn);
            env->alg[vn] = '\0';
            if (hem_cipher_kind(env->alg) == 0) {
                *why = "alg is not one of the seven cipher selectors";
                return -1;
            }
            break;
        case F_IV:
            if (decode_field(v, vn, env->iv, sizeof env->iv, &env->iv_len,
                             why, "iv is not padded standard base64",
                             "iv is longer than 16 bytes") != 0) {
                return -1;
            }
            break;
        case F_TAG:
            if (decode_field(v, vn, env->tag, sizeof env->tag, &env->tag_len,
                             why, "tag is not padded standard base64",
                             "tag is not 16 bytes") != 0) {
                return -1;
            }
            break;
        default:                               /* F_CT */
            if (decode_field(v, vn, env->ct, sizeof env->ct, &env->ct_len,
                             why, "ct is not padded standard base64",
                             "ct is longer than 2064 bytes") != 0) {
                return -1;
            }
            break;
        }
    }
    if (lines == 0) {
        *why = FIRST_LINE_WHY;
        return -1;
    }
    if (!(seen & (1u << F_ALG))) {
        *why = "the alg field is missing";
        return -1;
    }
    if (!(seen & (1u << F_IV))) {
        *why = "the iv field is missing";
        return -1;
    }
    if (!(seen & (1u << F_CT))) {
        *why = "the ct field is missing";
        return -1;
    }
    kind = hem_cipher_kind(env->alg);
    if (kind == HEM_CIPHER_KIND_CBC && (seen & (1u << F_TAG))) {
        *why = "a tag in a CBC envelope (CBC has no tag)";
        return -1;
    }
    if (kind != HEM_CIPHER_KIND_CBC && !(seen & (1u << F_TAG))) {
        *why = "the tag field is missing (GCM / ChaCha20-Poly1305)";
        return -1;
    }
    if (kind != HEM_CIPHER_KIND_CBC && env->tag_len != EHEM_CIPHER_TAG_LEN) {
        *why = "tag is not 16 bytes";
        return -1;
    }
    if (!iv_len_ok(kind, env->iv_len)) {
        *why = "iv is not of a length the alg takes (CBC 16, GCM 12 or 16, "
               "ChaCha20-Poly1305 12)";
        return -1;
    }
    if (env->ct_len == 0) {
        *why = "ct is empty";
        return -1;
    }
    if (kind == HEM_CIPHER_KIND_CBC && env->ct_len % 16 != 0) {
        *why = "a CBC ct that is not whole 16-byte blocks";
        return -1;
    }
    return 0;
}

/* --- shared local checks -------------------------------------------------- */

/* The key flow of every subcommand: KID, the peer, --hkdf-ctx / --salt. */
typedef struct {
    uint8_t          pub[EHEM_ECDH_PUBKEY_MAX];
    size_t           pub_len;
    uint8_t          hctx[EHEM_HKDF_CTX_MAX];
    size_t           hctx_len;
    uint8_t          salt[EHEM_HKDF_SALT_MAX];
    size_t           salt_len;
    ehem_derive_args d;
    bool             peer;
} key_flow;

static void flow_wipe(key_flow *k)
{
    hem_tool_wipe(k->hctx, sizeof k->hctx);
    hem_tool_wipe(k->salt, sizeof k->salt);
}

/* implements: REQ-TOOL-059 / 062 - the stored or the ECDH-derived key.
 * Returns 0, or HEM_CIPHER_USAGE after one line on `err`. */
static int key_flow_args(const char *cmd, const hem_cipher_opts *o,
                         key_flow *k, FILE *err)
{
    memset(k, 0, sizeof *k);
    if (!hem_tool_kid_ok(o->kid)) {
        fprintf(err, "error: '%s' needs a key id KID (exactly 32 hex chars) "
                     "- an AES key, or with a peer an ECDH private key\n",
                cmd);
        return HEM_CIPHER_USAGE;
    }
    if (hem_ecdh_peer_args(cmd, o->peer_kid, o->peer_pub, false, k->pub,
                           &k->pub_len, err) != 0) {
        return HEM_CIPHER_USAGE;
    }
    k->peer = (o->peer_kid != NULL || o->peer_pub != NULL);
    if (!k->peer && (o->hkdf_ctx != NULL || o->salt != NULL)) {
        fprintf(err, "error: --hkdf-ctx and --salt are inputs of the derived "
                     "key - they need --peer-kid KID2 or --peer-pub FILE\n");
        return HEM_CIPHER_USAGE;
    }
    if (hem_bytes_option("--hkdf-ctx", o->hkdf_ctx, k->hctx, sizeof k->hctx,
                         &k->hctx_len, err) != 0 ||
        hem_bytes_option("--salt", o->salt, k->salt, sizeof k->salt,
                         &k->salt_len, err) != 0) {
        flow_wipe(k);
        return HEM_CIPHER_USAGE;
    }
    if (k->hctx_len >= 7 && memcmp(k->hctx, "encedo-", 7) == 0) {
        fprintf(err, "error: --hkdf-ctx: a value starting \"encedo-\" is "
                     "reserved for the device's own labels\n");
        flow_wipe(k);
        return HEM_CIPHER_USAGE;
    }
    if (k->peer) {
        k->d.ext_kid = o->peer_kid;
        k->d.pubkey = k->pub_len > 0 ? k->pub : NULL;
        k->d.pubkey_len = k->pub_len;
        k->d.hkdf_ctx = k->hctx_len > 0 ? k->hctx : NULL;
        k->d.hkdf_ctx_len = k->hctx_len;
        k->d.hkdf_salt = k->salt_len > 0 ? k->salt : NULL;
        k->d.hkdf_salt_len = k->salt_len;
    }
    return 0;
}

/* The firmware check (when asked) and the login: 0, or the exit code. */
static int connect_login(ehem_ctx *ctx, const hem_cipher_opts *o, FILE *err)
{
    ehem_rc rc;
    int ret = hem_tool_firmware_gate(ctx, o->check_firmware, o->passphrase,
                                     o->mobile, err);
    if (ret != 0) {
        return ret;
    }
    rc = hem_tool_login(ctx, o->passphrase, o->mobile, err);
    if (rc != EHEM_OK) {
        return hem_tool_login_exit(rc, HEM_CIPHER_USAGE, HEM_CIPHER_RUNTIME);
    }
    return 0;
}

/* The common failure report: the KID of a 404, the likely causes of a
 * device 400 / 406 (REQ-TOOL-037: still exit 1), then the exit code. */
static int fail(ehem_ctx *ctx, ehem_rc rc, const hem_cipher_opts *o,
                const char *what, bool peer, bool wrap, FILE *err)
{
    const ehem_error *e = ehem_last_error(ctx);
    long http = (e != NULL) ? e->http_status : 0;

    if (rc == EHEM_ERR_NOT_FOUND) {
        fprintf(err, "error: key not found: %s\n", o->kid);
        return HEM_CIPHER_RUNTIME;
    }
    hem_tool_report(err, ctx, rc, what);
    if (rc == EHEM_ERR_ARG && http == 400) {
        if (peer) {
            fprintf(err, "with a peer, KID must be an ECDH private key (P-256 "
                         "/ -384 / -521, secp256k1, X25519, X448, Ed25519 with "
                         "ECDH)%s\n",
                    wrap ? ", and the blob whole 8-byte blocks" : "");
        } else if (wrap) {
            fprintf(err, "the KEK must be an AES key of exactly the --alg "
                         "size (default AES256: an AES128 key needs --alg "
                         "AES128), and the input whole 8-byte blocks\n");
        } else {
            fprintf(err, "the key must be an AES key of exactly the cipher's "
                         "size (AES128-* an AES128 key ... AES256-* an AES256 "
                         "key; CHACHA20-POLY1305 an AES256 key)\n");
        }
    } else if (rc == EHEM_ERR_DEVICE && http == 406) {
        fprintf(err, "the device could not complete it%s\n",
                peer ? ": with a peer also a peer key that is missing, lacks "
                       "ECDH or is on another curve, or a bad peer point"
                     : " (a library failure)");
    }
    return hem_tool_fail_exit(ctx, rc, err, HEM_CIPHER_USAGE,
                              HEM_CIPHER_RUNTIME);
}

static int read_input(const hem_cipher_opts *o, uint8_t *buf, size_t cap,
                      size_t *len, bool *over, FILE *err)
{
    if (hem_io_read_all(o->in_path, o->in, buf, cap, len, over) != 0) {
        fprintf(err, "error: cannot read '%s'\n",
                o->in_path != NULL ? o->in_path : "stdin");
        return HEM_CIPHER_USAGE;
    }
    return 0;
}

static int aad_arg(const hem_cipher_opts *o, int kind, uint8_t *aad,
                   size_t *aad_len, FILE *err)
{
    if (hem_bytes_option("--aad", o->aad, aad, EHEM_CIPHER_AAD_MAX, aad_len,
                         err) != 0) {
        return HEM_CIPHER_USAGE;
    }
    if (*aad_len > 0 && kind == HEM_CIPHER_KIND_CBC) {
        fprintf(err, "error: --aad is for GCM / ChaCha20-Poly1305 - CBC "
                     "authenticates nothing\n");
        return HEM_CIPHER_USAGE;
    }
    return 0;
}

/* --- cipher encrypt (REQ-TOOL-059) ---------------------------------------- */

int hem_cipher_encrypt_run(ehem_ctx *ctx, const hem_cipher_opts *o)
{
    FILE *out = (o->out != NULL) ? o->out : stdout;
    FILE *err = or_stderr(o->err);
    static key_flow k;
    static uint8_t msg[EHEM_CIPHER_MSG_MAX];
    uint8_t aad[EHEM_CIPHER_AAD_MAX];
    size_t msg_len = 0, aad_len = 0;
    bool over = false;
    ehem_ciphertext *c = NULL;
    ehem_rc rc;
    int kind, ret;

    ret = key_flow_args("cipher encrypt", o, &k, err);
    if (ret != 0) {
        return ret;
    }
    ret = HEM_CIPHER_USAGE;
    if (o->alg == NULL) {
        fprintf(err, "error: 'cipher encrypt' needs --alg ALG - " ALG_LIST
                     "\n");
        goto done;
    }
    kind = hem_cipher_kind(o->alg);
    if (kind == 0) {
        fprintf(err, "error: --alg is " ALG_LIST " (exactly so; ECB is not "
                     "offered by firmware 1.3.x)\n");
        goto done;
    }
    if (aad_arg(o, kind, aad, &aad_len, err) != 0) {
        goto done;
    }
    if (o->out_path != NULL &&
        hem_io_out_check("--out", o->out_path, err) != 0) {
        goto done;
    }
    if (read_input(o, msg, sizeof msg, &msg_len, &over, err) != 0) {
        goto done;
    }
    if (msg_len == 0) {
        fprintf(err, "error: empty plaintext - the device encrypts 1..%d "
                     "bytes\n", EHEM_CIPHER_MSG_MAX);
        goto done;
    }
    if (over) {
        fprintf(err, "error: the plaintext exceeds the device cap of %d "
                     "bytes\n", EHEM_CIPHER_MSG_MAX);
        goto done;
    }

    ret = connect_login(ctx, o, err);
    if (ret != 0) {
        goto done;
    }
    rc = ehem_encrypt(ctx, o->kid, o->alg, msg, msg_len,
                      aad_len > 0 ? aad : NULL, aad_len,
                      k.peer ? &k.d : NULL, &c);
    if (rc != EHEM_OK) {
        ret = fail(ctx, rc, o, "cipher encrypt", k.peer, false, err);
        goto done;
    }
    if (o->out_path != NULL) {
        FILE *f = fopen(o->out_path, "wb");
        if (f == NULL || hem_cipher_envelope_write(f, o->alg, c->iv,
                                                   c->iv_len, c->tag,
                                                   c->tag_len, c->ciphertext,
                                                   c->ciphertext_len) != 0) {
            fprintf(err, "error: --out %s: cannot write the file\n",
                    o->out_path);
            ret = HEM_CIPHER_RUNTIME;
        } else {
            ret = HEM_CIPHER_OK;
        }
        if (f != NULL && fclose(f) != 0) {
            fprintf(err, "error: --out %s: cannot write the file\n",
                    o->out_path);
            ret = HEM_CIPHER_RUNTIME;
        }
    } else {
        ret = hem_cipher_envelope_write(out, o->alg, c->iv, c->iv_len,
                                        c->tag, c->tag_len, c->ciphertext,
                                        c->ciphertext_len) == 0
                  ? HEM_CIPHER_OK : HEM_CIPHER_RUNTIME;
    }
    ehem_ciphertext_free(c);
done:
    hem_tool_wipe(msg, sizeof msg);
    hem_tool_wipe(aad, sizeof aad);
    flow_wipe(&k);
    return ret;
}

/* --- cipher decrypt (REQ-TOOL-060) ---------------------------------------- */

int hem_cipher_decrypt_run(ehem_ctx *ctx, const hem_cipher_opts *o)
{
    FILE *out = (o->out != NULL) ? o->out : stdout;
    FILE *err = or_stderr(o->err);
    static key_flow k;
    static uint8_t text[HEM_CIPHER_ENVELOPE_MAX];
    static hem_cipher_envelope env;
    uint8_t aad[EHEM_CIPHER_AAD_MAX];
    size_t aad_len = 0, text_len = 0;
    bool raw = (o->ct_path != NULL);
    bool over = false;
    const char *why = NULL;
    ehem_plaintext *p = NULL;
    ehem_rc rc;
    int kind = 0, ret;

    memset(&env, 0, sizeof env);
    ret = key_flow_args("cipher decrypt", o, &k, err);
    if (ret != 0) {
        return ret;
    }
    ret = HEM_CIPHER_USAGE;
    if (raw && o->in_path != NULL) {
        fprintf(err, "error: --in reads an envelope; --ct the raw ciphertext "
                     "(with --alg, --iv, --tag) - not both\n");
        goto done;
    }
    if (!raw && (o->alg != NULL || o->iv != NULL || o->tag != NULL)) {
        fprintf(err, "error: --alg / --iv / --tag go with --ct FILE - an "
                     "envelope names its own alg, iv and tag\n");
        goto done;
    }
    if (raw) {
        if (o->alg == NULL || o->iv == NULL) {
            fprintf(err, "error: the raw parts need --alg ALG, --iv BYTES and "
                         "--ct FILE (and --tag BYTES for GCM / "
                         "ChaCha20-Poly1305)\n");
            goto done;
        }
        kind = hem_cipher_kind(o->alg);
        if (kind == 0) {
            fprintf(err, "error: --alg is " ALG_LIST " (exactly so)\n");
            goto done;
        }
        snprintf(env.alg, sizeof env.alg, "%s", o->alg);
        if (hem_bytes_option("--iv", o->iv, env.iv, sizeof env.iv,
                             &env.iv_len, err) != 0) {
            goto done;
        }
        if (!iv_len_ok(kind, env.iv_len)) {
            fprintf(err, "error: --iv: %s takes a %s-byte iv\n", o->alg,
                    kind == HEM_CIPHER_KIND_CBC ? "16"
                    : kind == HEM_CIPHER_KIND_GCM ? "12 (or 16)" : "12");
            goto done;
        }
        if (kind == HEM_CIPHER_KIND_CBC && o->tag != NULL) {
            fprintf(err, "error: --tag: CBC has no tag\n");
            goto done;
        }
        if (kind != HEM_CIPHER_KIND_CBC) {
            if (o->tag == NULL) {
                fprintf(err, "error: %s needs --tag BYTES (the 16-byte "
                             "tag)\n", o->alg);
                goto done;
            }
            if (hem_bytes_option("--tag", o->tag, env.tag, sizeof env.tag,
                                 &env.tag_len, err) != 0) {
                goto done;
            }
            if (env.tag_len != EHEM_CIPHER_TAG_LEN) {
                fprintf(err, "error: --tag is 16 bytes\n");
                goto done;
            }
        }
    }
    if (o->out_path != NULL &&
        hem_secret_path_check("--out", o->out_path, err) != 0) {
        goto done;
    }
    if (raw) {
        if (hem_io_read_all(o->ct_path, NULL, env.ct, sizeof env.ct,
                            &env.ct_len, &over) != 0) {
            fprintf(err, "error: --ct %s: cannot read the file\n",
                    o->ct_path);
            goto done;
        }
        if (env.ct_len == 0 || over) {
            fprintf(err, "error: --ct %s: a ciphertext is 1..%d bytes\n",
                    o->ct_path, EHEM_CIPHER_CT_MAX);
            goto done;
        }
        if (kind == HEM_CIPHER_KIND_CBC && env.ct_len % 16 != 0) {
            fprintf(err, "error: --ct %s: a CBC ciphertext is whole 16-byte "
                         "blocks\n", o->ct_path);
            goto done;
        }
    } else {
        if (read_input(o, text, sizeof text, &text_len, &over, err) != 0) {
            goto done;
        }
        if (over || hem_cipher_envelope_parse(text, text_len, &env,
                                              &why) != 0) {
            fprintf(err, "error: the envelope is refused: %s\n",
                    over ? "longer than 8192 bytes" : why);
            goto done;
        }
        kind = hem_cipher_kind(env.alg);
    }
    if (aad_arg(o, kind, aad, &aad_len, err) != 0) {
        goto done;
    }

    ret = connect_login(ctx, o, err);
    if (ret != 0) {
        goto done;
    }
    rc = ehem_decrypt(ctx, o->kid, env.alg, env.ct, env.ct_len, env.iv,
                      env.iv_len, env.tag_len > 0 ? env.tag : NULL,
                      env.tag_len, aad_len > 0 ? aad : NULL, aad_len,
                      k.peer ? &k.d : NULL, &p);
    if (rc == EHEM_ERR_DEVICE && ehem_last_error(ctx) != NULL &&
        ehem_last_error(ctx)->http_status == 406) {
        /* implements: REQ-TOOL-060 - the device's "did not decrypt". */
        fprintf(err, "error: the ciphertext did not decrypt: the key, peer, "
                     "--hkdf-ctx / --salt, iv, tag, aad or the data differ "
                     "from the encrypting side%s\n",
                kind == HEM_CIPHER_KIND_CBC ? " (CBC: a wrong padding)" : "");
        ret = HEM_CIPHER_NOT_DECRYPTED;
        goto done;
    }
    if (rc != EHEM_OK) {
        ret = fail(ctx, rc, o, "cipher decrypt", k.peer, false, err);
        goto done;
    }
    /* implements: REQ-TOOL-038 - the plaintext is a secret output. */
    if (o->out_path != NULL) {
        ret = hem_secret_write_file("--out", o->out_path, p->plaintext,
                                    p->plaintext_len, err) != 0
                  ? HEM_CIPHER_RUNTIME : HEM_CIPHER_OK;
    } else {
        ret = hem_secret_write_stdout(out, err, "the plaintext", "--out",
                                      p->plaintext, p->plaintext_len,
                                      HEM_SECRET_RAW) != 0
                  ? HEM_CIPHER_RUNTIME : HEM_CIPHER_OK;
    }
    ehem_plaintext_free(p);      /* zeroizes */
done:
    hem_tool_wipe(aad, sizeof aad);
    flow_wipe(&k);
    return ret;
}

/* --- cipher wrap / unwrap (REQ-TOOL-062 / 063) ---------------------------- */

/* The --iv buffer: a value up to 64 bytes decodes, so a wrong length gets
 * the 8-byte message rather than the generic "longer than" one. */
#define WRAP_IV_CAP 64

/* The KEK size, the IV and the output choice shared by wrap and unwrap. */
static int wrap_args(const hem_cipher_opts *o, uint8_t *iv, size_t *iv_len,
                     FILE *err)
{
    int outs = (o->out_path != NULL) + (o->hex ? 1 : 0) + (o->raw ? 1 : 0);
    if (!kek_ok(o->alg)) {
        fprintf(err, "error: --alg is the KEK size: AES128, AES192 or AES256 "
                     "(exactly so; default AES256)\n");
        return HEM_CIPHER_USAGE;
    }
    if (outs > 1) {
        fprintf(err, "error: --out, --hex and --raw are mutually exclusive\n");
        return HEM_CIPHER_USAGE;
    }
    if (hem_bytes_option("--iv", o->iv, iv, WRAP_IV_CAP, iv_len,
                         err) != 0) {
        return HEM_CIPHER_USAGE;
    }
    if (*iv_len != 0 && *iv_len != EHEM_WRAP_IV_LEN) {
        fprintf(err, "error: --iv is the 8-byte RFC 3394 initial value "
                     "(default A6A6A6A6A6A6A6A6)\n");
        return HEM_CIPHER_USAGE;
    }
    return 0;
}

int hem_cipher_wrap_run(ehem_ctx *ctx, const hem_cipher_opts *o)
{
    FILE *out = (o->out != NULL) ? o->out : stdout;
    FILE *err = or_stderr(o->err);
    static key_flow k;
    static uint8_t msg[EHEM_WRAP_MSG_MAX];
    uint8_t iv[WRAP_IV_CAP];
    size_t msg_len = 0, iv_len = 0;
    bool over = false;
    ehem_wrapped *w = NULL;
    ehem_rc rc;
    int ret;

    ret = key_flow_args("cipher wrap", o, &k, err);
    if (ret != 0) {
        return ret;
    }
    ret = HEM_CIPHER_USAGE;
    if (wrap_args(o, iv, &iv_len, err) != 0) {
        goto done;
    }
    if (o->out_path != NULL &&
        hem_io_out_check("--out", o->out_path, err) != 0) {
        goto done;
    }
    if (read_input(o, msg, sizeof msg, &msg_len, &over, err) != 0) {
        goto done;
    }
    if (over || msg_len < 16 || msg_len % 8 != 0) {
        /* implements: REQ-TOOL-062 - the RFC 3394 alignment, checked here so
         * the device's two refusals (400 / 406) become one usage error. */
        fprintf(err, "error: the key material to wrap is 16..%d bytes in "
                     "whole 8-byte blocks (RFC 3394; got %s%lu)\n",
                EHEM_WRAP_MSG_MAX, over ? "more than " : "",
                (unsigned long)msg_len);
        goto done;
    }

    ret = connect_login(ctx, o, err);
    if (ret != 0) {
        goto done;
    }
    rc = ehem_wrap(ctx, o->kid, o->alg, msg, msg_len, k.peer ? &k.d : NULL,
                   iv_len > 0 ? iv : NULL, iv_len, &w);
    if (rc != EHEM_OK) {
        ret = fail(ctx, rc, o, "cipher wrap", k.peer, true, err);
        goto done;
    }
    if (o->out_path != NULL) {
        ret = hem_io_write_file("--out", o->out_path, w->data, w->data_len,
                                err) != 0 ? HEM_CIPHER_RUNTIME : HEM_CIPHER_OK;
    } else {
        if (o->raw) {
#ifdef _WIN32
            _setmode(_fileno(out), _O_BINARY);
#endif
            fwrite(w->data, 1, w->data_len, out);
        } else if (o->hex) {
            hem_tool_fprint_hex(out, w->data, w->data_len);
            fputc('\n', out);
        } else {
            hem_tool_fprint_b64(out, w->data, w->data_len);
            fputc('\n', out);
        }
        ret = (fflush(out) == 0 && !ferror(out)) ? HEM_CIPHER_OK
                                                 : HEM_CIPHER_RUNTIME;
    }
    ehem_wrapped_free(w);
done:
    hem_tool_wipe(msg, sizeof msg);
    flow_wipe(&k);
    return ret;
}

int hem_cipher_unwrap_run(ehem_ctx *ctx, const hem_cipher_opts *o)
{
    FILE *out = (o->out != NULL) ? o->out : stdout;
    FILE *err = or_stderr(o->err);
    static key_flow k;
    /* wrap's base64 line of the largest blob (2064 B -> 2752 chars) and
     * its line end fit; one byte more is refused. */
    static uint8_t text[4096];
    static uint8_t blob[EHEM_UNWRAP_MSG_MAX];
    uint8_t iv[WRAP_IV_CAP];
    size_t text_len = 0, blob_len = 0, iv_len = 0;
    bool over = false;
    ehem_unwrapped *u = NULL;
    ehem_rc rc;
    int ret;

    ret = key_flow_args("cipher unwrap", o, &k, err);
    if (ret != 0) {
        return ret;
    }
    ret = HEM_CIPHER_USAGE;
    if (wrap_args(o, iv, &iv_len, err) != 0) {
        goto done;
    }
    if (o->out_path != NULL &&
        hem_secret_path_check("--out", o->out_path, err) != 0) {
        goto done;
    }
    if (read_input(o, text, sizeof text, &text_len, &over, err) != 0) {
        goto done;
    }
    if (over) {
        fprintf(err, "error: the blob is longer than any the device unwraps "
                     "(%d bytes, or their base64 line)\n",
                EHEM_UNWRAP_MSG_MAX);
        goto done;
    }
    if (text_len % 8 == 0) {
        /* implements: REQ-TOOL-063 - whole 8-byte blocks: the raw blob (what
         * wrap --raw / --out write). */
        if (text_len > sizeof blob) {
            fprintf(err, "error: the blob is longer than %d bytes\n",
                    EHEM_UNWRAP_MSG_MAX);
            goto done;
        }
        memcpy(blob, text, text_len);
        blob_len = text_len;
    } else {
        /* wrap's default base64 line: one final LF / CRLF allowed. */
        size_t n = text_len;
        if (n > 0 && text[n - 1] == '\n') {
            n--;
            if (n > 0 && text[n - 1] == '\r') {
                n--;
            }
        }
        if (hem_b64_decode_strict((const char *)text, n, blob, sizeof blob,
                                  &blob_len) != 0) {
            fprintf(err, "error: the input is neither a raw blob (whole "
                         "8-byte blocks) nor the base64 line cipher wrap "
                         "prints (keep its line end)\n");
            goto done;
        }
    }
    if (blob_len < 24 || blob_len % 8 != 0) {
        fprintf(err, "error: a wrapped blob is 24..%d bytes in whole 8-byte "
                     "blocks (got %lu)\n", EHEM_UNWRAP_MSG_MAX,
                (unsigned long)blob_len);
        goto done;
    }

    ret = connect_login(ctx, o, err);
    if (ret != 0) {
        goto done;
    }
    rc = ehem_unwrap(ctx, o->kid, o->alg, blob, blob_len,
                     k.peer ? &k.d : NULL, iv_len > 0 ? iv : NULL, iv_len,
                     &u);
    if (rc == EHEM_ERR_DEVICE && ehem_last_error(ctx) != NULL &&
        ehem_last_error(ctx)->http_status == 406) {
        fprintf(err, "error: the RFC 3394 integrity check failed: another "
                     "KEK, --alg, --iv, peer, --hkdf-ctx or --salt than the "
                     "wrapping side's, or a modified blob%s\n",
                k.peer ? " (or a peer key that is missing, lacks ECDH or is "
                         "on another curve)" : "");
        ret = HEM_CIPHER_UNWRAP_FAILED;
        goto done;
    }
    if (rc != EHEM_OK) {
        ret = fail(ctx, rc, o, "cipher unwrap", k.peer, true, err);
        goto done;
    }
    /* implements: REQ-TOOL-038 - the key material is a secret output. */
    if (o->out_path != NULL) {
        ret = hem_secret_write_file("--out", o->out_path, u->data,
                                    u->data_len, err) != 0
                  ? HEM_CIPHER_RUNTIME : HEM_CIPHER_OK;
    } else {
        ret = hem_secret_write_stdout(out, err, "the unwrapped key material",
                                      "--out", u->data, u->data_len,
                                      o->raw ? HEM_SECRET_RAW
                                             : (o->hex ? HEM_SECRET_HEX
                                                       : HEM_SECRET_B64)) != 0
                  ? HEM_CIPHER_RUNTIME : HEM_CIPHER_OK;
    }
    ehem_unwrapped_free(u);      /* zeroizes */
done:
    hem_tool_wipe(text, sizeof text);
    hem_tool_wipe(blob, sizeof blob);
    flow_wipe(&k);
    return ret;
}

/* --- help paragraphs ------------------------------------------------------ */

void hem_cipher_help(FILE *f)
{
    fprintf(f,
        "\nThe derived key (with --peer-kid / --peer-pub), reproducible outside:\n"
        "  key = HKDF-SHA512(IKM = the ECDH shared secret, salt = --salt,\n"
        "        info = \"encedo-encrypt:v1:<alg in lower case>:\" || --hkdf-ctx,\n"
        "        L = 16 / 24 / 32 by the AES size, 32 for CHACHA20-POLY1305)\n"
        "The envelope (cipher encrypt writes, cipher decrypt reads):\n"
        "  format: " HEM_CIPHER_ENVELOPE_FORMAT "\n"
        "  alg: <ALG>\n"
        "  iv: <base64>       (CBC 16 bytes, GCM / ChaCha20-Poly1305 12)\n"
        "  tag: <base64>      (GCM / ChaCha20-Poly1305 only, 16 bytes)\n"
        "  ct: <base64>       (without the tag)\n"
        "It names no key, peer, --hkdf-ctx, --salt or --aad: the decrypting\n"
        "side gives the same ones.\n");
}

void hem_cipher_wrap_help(FILE *f)
{
    fprintf(f,
        "\nThe derived KEK (with --peer-kid / --peer-pub), reproducible outside:\n"
        "  KEK = HKDF-SHA512(IKM = the ECDH shared secret, salt = --salt,\n"
        "        info = \"encedo-wrap:v1:aes<bits>:\" || --hkdf-ctx, L = bits / 8)\n"
        "(firmware 1.3.1's label: blobs a derived KEK of older firmware wrapped\n"
        "do not unwrap). unwrap takes the raw blob (whole 8-byte blocks) or the\n"
        "base64 line wrap prints - keep that line's line end.\n");
}
