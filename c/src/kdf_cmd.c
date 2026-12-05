/*
 * kdf_cmd.c — hem-tool `kdf KID` (see kdf_cmd.h).
 *
 * implements: REQ-TOOL-047
 *
 * Public-API-only (include/ehem/), so the same code drives the real device
 * from main() and the fake transport from the unit tests.
 */
#include "kdf_cmd.h"

#include <stdint.h>
#include <string.h>

#include "ehem/auth.h"
#include "ehem/crypto.h"

#include "bytes_arg.h"
#include "keys.h"        /* hem_tool_kid_ok */
#include "secret_out.h"
#include "tool_auth.h"

static FILE *or_stderr(FILE *f) { return (f != NULL) ? f : stderr; }

/* --len: decimal digits only, EHEM_KDF_LEN_MIN..EHEM_KDF_LEN_MAX. */
static int parse_len(const char *s, size_t *n)
{
    size_t v = 0, i;
    if (s == NULL) {
        *n = HEM_KDF_DEFAULT_LEN;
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
    if (v < EHEM_KDF_LEN_MIN || v > EHEM_KDF_LEN_MAX) {
        return -1;
    }
    *n = v;
    return 0;
}

int hem_kdf_run(ehem_ctx *ctx, const hem_kdf_opts *o)
{
    FILE *out = (o->out != NULL) ? o->out : stdout;
    FILE *err = or_stderr(o->err);
    const char *alg = (o->alg != NULL) ? o->alg : EHEM_KDF_ALG_HKDF;
    uint8_t salt[EHEM_HKDF_SALT_MAX], info[EHEM_HKDF_CTX_MAX];
    uint8_t okm[EHEM_KDF_LEN_MAX];
    size_t salt_len = 0, info_len = 0, len = 0;
    ehem_rc rc;
    int ret, outs;

    if (!hem_tool_kid_ok(o->kid)) {
        fprintf(err, "error: 'kdf' needs a key id KID (exactly 32 hex chars) "
                     "- an HMAC SHA2-256 / SHA2-384 / SHA2-512 key\n");
        return HEM_KDF_USAGE;
    }
    if (strcmp(alg, EHEM_KDF_ALG_HKDF) != 0 &&
        strcmp(alg, EHEM_KDF_ALG_SP800_108) != 0) {
        fprintf(err, "error: --alg is HKDF or SP800-108 (exactly so)\n");
        return HEM_KDF_USAGE;
    }
    if (parse_len(o->len, &len) != 0) {
        fprintf(err, "error: --len is a number of bytes, %d..%d\n",
                EHEM_KDF_LEN_MIN, EHEM_KDF_LEN_MAX);
        return HEM_KDF_USAGE;
    }
    outs = (o->out_path != NULL) + (o->hex ? 1 : 0) + (o->raw ? 1 : 0);
    if (outs > 1) {
        fprintf(err, "error: --out, --hex and --raw are mutually exclusive\n");
        return HEM_KDF_USAGE;
    }
    if (hem_bytes_option("--salt", o->salt, salt, sizeof salt, &salt_len,
                         err) != 0 ||
        hem_bytes_option("--info", o->info, info, sizeof info, &info_len,
                         err) != 0) {
        return HEM_KDF_USAGE;
    }
    if (salt_len > 0 && strcmp(alg, EHEM_KDF_ALG_SP800_108) == 0) {
        fprintf(err, "error: --salt is HKDF's - SP800-108 takes no salt (put "
                     "the context into --info)\n");
        return HEM_KDF_USAGE;
    }
    if (info_len >= 7 && memcmp(info, "encedo-", 7) == 0) {
        fprintf(err, "error: --info: a value starting \"encedo-\" is "
                     "reserved for the device's own labels\n");
        return HEM_KDF_USAGE;
    }
    if (o->out_path != NULL &&
        hem_secret_path_check("--out", o->out_path, err) != 0) {
        return HEM_KDF_USAGE;
    }

    ret = hem_tool_firmware_gate(ctx, o->check_firmware, o->passphrase,
                                 o->mobile, err);
    if (ret != 0) {
        return ret;
    }
    rc = hem_tool_login(ctx, o->passphrase, o->mobile, err);
    if (rc != EHEM_OK) {
        return hem_tool_login_exit(rc, HEM_KDF_USAGE, HEM_KDF_RUNTIME);
    }
    rc = ehem_kdf(ctx, o->kid, alg, salt_len > 0 ? salt : NULL, salt_len,
                  info_len > 0 ? info : NULL, info_len, okm, len);
    if (rc == EHEM_ERR_NOT_FOUND) {
        fprintf(err, "error: key not found: %s\n", o->kid);
        hem_tool_wipe(okm, sizeof okm);
        return HEM_KDF_RUNTIME;
    }
    if (rc != EHEM_OK) {
        const ehem_error *e = ehem_last_error(ctx);
        hem_tool_report(err, ctx, rc, "kdf");
        if (e != NULL && e->http_status == 400) {
            fprintf(err, "kdf needs an HMAC SHA2-256 / SHA2-384 / SHA2-512 "
                         "key (hem-tool keys gen SHA2-256 --label L)\n");
        }
        hem_tool_wipe(okm, sizeof okm);
        return hem_tool_fail_exit(ctx, rc, err, HEM_KDF_USAGE,
                                  HEM_KDF_RUNTIME);
    }

    /* implements: REQ-TOOL-038 - the derived bytes are a secret output. */
    if (o->out_path != NULL) {
        /* After the request: a failed write is runtime, not usage. */
        ret = hem_secret_write_file("--out", o->out_path, okm, len, err) != 0
                  ? HEM_KDF_RUNTIME : HEM_KDF_OK;
    } else {
        ret = hem_secret_write_stdout(out, err, "the derived key material",
                                      "--out", okm, len,
                                      o->raw ? HEM_SECRET_RAW
                                             : (o->hex ? HEM_SECRET_HEX
                                                       : HEM_SECRET_B64)) != 0
                  ? HEM_KDF_RUNTIME : HEM_KDF_OK;
    }
    hem_tool_wipe(okm, sizeof okm);
    return ret;
}
