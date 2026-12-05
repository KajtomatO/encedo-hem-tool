/*
 * ecdh_cmd.c — hem-tool `ecdh KID` (see ecdh_cmd.h).
 *
 * implements: REQ-TOOL-056
 *
 * Public-API-only (include/ehem/), so the same code drives the real device
 * from main() and the fake transport from the unit tests.
 */
#include "ecdh_cmd.h"

#include <stdint.h>
#include <string.h>

#include "ehem/auth.h"
#include "ehem/crypto.h"

#include "bytes_arg.h"
#include "cmd_io.h"
#include "keys.h"        /* hem_tool_kid_ok */
#include "secret_out.h"
#include "tool_auth.h"

static FILE *or_stderr(FILE *f) { return (f != NULL) ? f : stderr; }

bool hem_ecdh_hash_ok(const char *h)
{
    static const char *const HASHES[] = {
        EHEM_HASH_ALG_SHA2_256, EHEM_HASH_ALG_SHA2_384, EHEM_HASH_ALG_SHA2_512,
        EHEM_HASH_ALG_SHA3_256, EHEM_HASH_ALG_SHA3_384, EHEM_HASH_ALG_SHA3_512
    };
    size_t i;
    for (i = 0; h != NULL && i < sizeof HASHES / sizeof HASHES[0]; i++) {
        if (strcmp(h, HASHES[i]) == 0) {
            return true;
        }
    }
    return false;
}

static bool hkdf_ok(const char *a)
{
    return a != NULL && (strcmp(a, EHEM_ECDH_HKDF_SHA2_256) == 0 ||
                         strcmp(a, EHEM_ECDH_HKDF_SHA2_384) == 0 ||
                         strcmp(a, EHEM_ECDH_HKDF_SHA2_512) == 0);
}

int hem_ecdh_peer_args(const char *cmd, const char *peer_kid,
                       const char *peer_pub, bool required, uint8_t *pub,
                       size_t *pub_len, FILE *err)
{
    *pub_len = 0;
    if (peer_kid != NULL && peer_pub != NULL) {
        fprintf(err, "error: --peer-kid and --peer-pub are mutually "
                     "exclusive (one peer)\n");
        return 2;
    }
    if (required && peer_kid == NULL && peer_pub == NULL) {
        fprintf(err, "error: '%s' needs the peer: --peer-kid KID2 (a stored "
                     "key) or --peer-pub FILE (its raw public key)\n", cmd);
        return 2;
    }
    if (peer_kid != NULL && !hem_tool_kid_ok(peer_kid)) {
        fprintf(err, "error: --peer-kid is a key id (exactly 32 hex chars)\n");
        return 2;
    }
    if (peer_pub != NULL) {
        bool over = false;
        if (hem_io_read_all(peer_pub, NULL, pub, EHEM_ECDH_PUBKEY_MAX,
                            pub_len, &over) != 0) {
            fprintf(err, "error: --peer-pub: cannot read '%s'\n", peer_pub);
            return 2;
        }
        if (over || *pub_len == 0) {
            fprintf(err, "error: --peer-pub: the file must hold the raw public "
                         "key, 1..%d bytes (the form of keys pub --raw; "
                         "X25519 / X448: 32 / 56 bytes)\n",
                    EHEM_ECDH_PUBKEY_MAX);
            return 2;
        }
    }
    return 0;
}

/* --len: decimal digits only, EHEM_HKDF_LEN_MIN..EHEM_HKDF_LEN_MAX; NULL =
 * 0 (the hash size). */
static int parse_len(const char *s, size_t *n)
{
    size_t v = 0, i;
    *n = 0;
    if (s == NULL) {
        return 0;
    }
    if (s[0] == '\0' || strlen(s) > 4) {
        return -1;
    }
    for (i = 0; s[i] != '\0'; i++) {
        if (s[i] < '0' || s[i] > '9') {
            return -1;
        }
        v = v * 10 + (size_t)(s[i] - '0');
    }
    if (v < EHEM_HKDF_LEN_MIN || v > EHEM_HKDF_LEN_MAX) {
        return -1;
    }
    *n = v;
    return 0;
}

int hem_ecdh_run(ehem_ctx *ctx, const hem_ecdh_opts *o)
{
    FILE *out = (o->out != NULL) ? o->out : stdout;
    FILE *err = or_stderr(o->err);
    uint8_t pub[EHEM_ECDH_PUBKEY_MAX];
    uint8_t salt[EHEM_HKDF_SALT_MAX], info[EHEM_HKDF_CTX_MAX];
    size_t pub_len = 0, salt_len = 0, info_len = 0, len = 0;
    bool raw_secret = (o->hash == NULL && o->hkdf == NULL);
    ehem_ecdh_secret *sec = NULL;
    ehem_hkdf_outputs *okm = NULL;
    const uint8_t *bytes;
    size_t n;
    const char *what;
    ehem_rc rc;
    int ret, outs;

    if (!hem_tool_kid_ok(o->kid)) {
        fprintf(err, "error: 'ecdh' needs a key id KID (exactly 32 hex chars) "
                     "- an ECDH private key\n");
        return HEM_ECDH_USAGE;
    }
    ret = hem_ecdh_peer_args("ecdh", o->peer_kid, o->peer_pub, true, pub,
                             &pub_len, err);
    if (ret != 0) {
        return HEM_ECDH_USAGE;
    }
    if (o->hash != NULL && o->hkdf != NULL) {
        fprintf(err, "error: --hash and --hkdf are mutually exclusive (a "
                     "digest of the secret, or HKDF output)\n");
        return HEM_ECDH_USAGE;
    }
    if (o->hash != NULL && !hem_ecdh_hash_ok(o->hash)) {
        fprintf(err, "error: --hash is SHA2-256, SHA2-384, SHA2-512, "
                     "SHA3-256, SHA3-384 or SHA3-512 (exactly so)\n");
        return HEM_ECDH_USAGE;
    }
    if (o->hkdf != NULL && !hkdf_ok(o->hkdf)) {
        fprintf(err, "error: --hkdf is HKDF-SHA2-256, HKDF-SHA2-384 or "
                     "HKDF-SHA2-512 (exactly so)\n");
        return HEM_ECDH_USAGE;
    }
    if (o->hkdf == NULL &&
        (o->salt != NULL || o->info != NULL || o->len != NULL)) {
        fprintf(err, "error: --salt, --info and --len are HKDF inputs - they "
                     "need --hkdf ALG\n");
        return HEM_ECDH_USAGE;
    }
    if (parse_len(o->len, &len) != 0) {
        fprintf(err, "error: --len is a number of bytes, %d..%d\n",
                EHEM_HKDF_LEN_MIN, EHEM_HKDF_LEN_MAX);
        return HEM_ECDH_USAGE;
    }
    outs = (o->out_path != NULL) + (o->hex ? 1 : 0) + (o->raw ? 1 : 0);
    if (outs > 1) {
        fprintf(err, "error: --out, --hex and --raw are mutually exclusive\n");
        return HEM_ECDH_USAGE;
    }
    if (hem_bytes_option("--salt", o->salt, salt, sizeof salt, &salt_len,
                         err) != 0 ||
        hem_bytes_option("--info", o->info, info, sizeof info, &info_len,
                         err) != 0) {
        return HEM_ECDH_USAGE;
    }
    if (info_len >= 7 && memcmp(info, "encedo-", 7) == 0) {
        fprintf(err, "error: --info: a value starting \"encedo-\" is "
                     "reserved for the device's own labels\n");
        return HEM_ECDH_USAGE;
    }
    if (o->out_path != NULL &&
        hem_secret_path_check("--out", o->out_path, err) != 0) {
        return HEM_ECDH_USAGE;
    }

    ret = hem_tool_firmware_gate(ctx, o->check_firmware, o->passphrase,
                                 o->mobile, err);
    if (ret != 0) {
        return ret;
    }
    rc = hem_tool_login(ctx, o->passphrase, o->mobile, err);
    if (rc != EHEM_OK) {
        return hem_tool_login_exit(rc, HEM_ECDH_USAGE, HEM_ECDH_RUNTIME);
    }
    if (o->hkdf != NULL) {
        ehem_hkdf_item it;
        memset(&it, 0, sizeof it);
        it.salt = salt_len > 0 ? salt : NULL;
        it.salt_len = salt_len;
        it.info = info_len > 0 ? info : NULL;
        it.info_len = info_len;
        it.len = len;
        rc = ehem_ecdh_hkdf(ctx, o->kid, o->peer_kid,
                            pub_len > 0 ? pub : NULL, pub_len, o->hkdf, &it,
                            1, &okm);
    } else {
        rc = ehem_ecdh(ctx, o->kid, o->peer_kid, pub_len > 0 ? pub : NULL,
                       pub_len, o->hash, &sec);
    }
    hem_tool_wipe(salt, sizeof salt);
    hem_tool_wipe(info, sizeof info);
    if (rc != EHEM_OK) {
        const ehem_error *e = ehem_last_error(ctx);
        long http = (e != NULL) ? e->http_status : 0;
        if (rc == EHEM_ERR_SCOPE_DENIED && raw_secret) {
            /* implements: REQ-TOOL-056 - the raw-secret rule, observable. */
            fprintf(err, "error: the device refused the raw shared secret: "
                         "its policy lacks raw_ecdh_enabled and the key lacks "
                         "mode ECDH_RAW - use --hash or --hkdf, or a key made "
                         "with --mode ECDH_RAW\n");
            return HEM_ECDH_RAW_REFUSED;
        }
        if (rc == EHEM_ERR_NOT_FOUND) {
            if (o->peer_kid != NULL) {
                fprintf(err, "error: key not found: %s or the peer %s\n",
                        o->kid, o->peer_kid);
            } else {
                fprintf(err, "error: key not found: %s\n", o->kid);
            }
            return HEM_ECDH_RUNTIME;
        }
        hem_tool_report(err, ctx, rc, "ecdh");
        if (rc == EHEM_ERR_ARG && http == 400) {
            fprintf(err, "the key is not an ECDH private key (an HPKE-only "
                         "key has no ECDH), the peer is on another curve or "
                         "lacks ECDH, or the public key is not a valid point "
                         "of the key's curve\n");
        }
        return hem_tool_fail_exit(ctx, rc, err, HEM_ECDH_USAGE,
                                  HEM_ECDH_RUNTIME);
    }

    /* implements: REQ-TOOL-038 - every ECDH output is secret. */
    if (okm != NULL) {
        bytes = okm->okm[0];
        n = okm->okm_len[0];
        what = "the derived key material";
    } else {
        bytes = sec->secret;
        n = sec->secret_len;
        what = raw_secret ? "the shared secret" : "the digest of the shared "
                                                  "secret";
    }
    if (o->out_path != NULL) {
        /* After the request: a failed write is runtime, not usage. */
        ret = hem_secret_write_file("--out", o->out_path, bytes, n, err) != 0
                  ? HEM_ECDH_RUNTIME : HEM_ECDH_OK;
    } else {
        ret = hem_secret_write_stdout(out, err, what, "--out", bytes, n,
                                      o->raw ? HEM_SECRET_RAW
                                             : (o->hex ? HEM_SECRET_HEX
                                                       : HEM_SECRET_B64)) != 0
                  ? HEM_ECDH_RUNTIME : HEM_ECDH_OK;
    }
    ehem_hkdf_outputs_free(okm);       /* both zeroize */
    ehem_ecdh_secret_free(sec);
    return ret;
}
