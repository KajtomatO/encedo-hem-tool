/*
 * keys_import.c - hem-tool `keys import TYPE` (see keys.h).
 *
 * implements: REQ-TOOL-066
 *
 * Public-API-only (include/ehem/), so the same code drives the real device
 * from main() and the fake transport from the unit tests.
 */
#include "keys.h"

#include <string.h>

#include "ehem/auth.h"
#include "ehem/keymgmt.h"

#include "cmd_io.h"
#include "tool_auth.h"

/* The modes the device refuses for every import (keymgmt.h
 * ehem_key_import_params: raw ECDH needs the private key; HPKE seal takes an
 * imported key without a flag). */
static bool mode_refused(const char *mode)
{
    return strstr(mode, "ECDH_RAW") != NULL || strstr(mode, "HPKE") != NULL;
}

int hem_keys_import_run(ehem_ctx *ctx, const hem_keys_import_opts *o)
{
    FILE *out = (o->out != NULL) ? o->out : stdout;
    FILE *err = (o->err != NULL) ? o->err : stderr;
    static uint8_t pub[EHEM_KEY_PUBKEY_MAX];
    size_t pub_len = 0;
    bool over = false;
    ehem_key_import_params p;
    char kid[EHEM_KID_HEX_SIZE] = {0};
    ehem_rc rc;
    int ret;

    if (o->type == NULL || o->type[0] == '\0') {
        fprintf(err, "error: 'keys import' needs the key's TYPE (SECP256R1, "
                     "CURVE25519, ED25519, MLDSA65, ... - the asymmetric "
                     "types of `hem-tool keys types`)\n");
        return HEM_KEYS_USAGE;
    }
    if (o->label == NULL || o->label[0] == '\0') {
        fprintf(err, "error: 'keys import' needs --label\n");
        return HEM_KEYS_USAGE;
    }
    if (o->mode != NULL && mode_refused(o->mode)) {
        fprintf(err, "error: --mode %s: the device refuses HPKE and ECDH_RAW "
                     "for every import (raw ECDH needs the private key; HPKE "
                     "seal takes an imported key without a mode) - use ECDH, "
                     "ExDSA or ECDH,ExDSA\n", o->mode);
        return HEM_KEYS_USAGE;
    }
    if (!hem_key_fields_ok(o->label, o->descr != NULL && o->descr[0] != '\0'
                                         ? o->descr : NULL, err)) {
        return HEM_KEYS_USAGE;
    }
    if (hem_io_read_all(o->in_path, o->in, pub, sizeof pub, &pub_len,
                        &over) != 0) {
        fprintf(err, "error: cannot read '%s'\n",
                o->in_path != NULL ? o->in_path : "stdin");
        return HEM_KEYS_USAGE;
    }
    if (pub_len == 0 || over) {
        fprintf(err, "error: the public key is 1..%d raw bytes (the form of "
                     "keys pub --raw: SECP* compressed SEC1, X25519 32 bytes, "
                     "...; not PEM)\n", EHEM_KEY_PUBKEY_MAX);
        return HEM_KEYS_USAGE;
    }

    ret = hem_tool_firmware_gate(ctx, o->check_firmware, o->passphrase,
                                 o->mobile, err);
    if (ret != 0) {
        return ret;
    }
    rc = hem_tool_login(ctx, o->passphrase, o->mobile, err);
    if (rc != EHEM_OK) {
        return hem_tool_login_exit(rc, HEM_KEYS_USAGE, HEM_KEYS_RUNTIME);
    }
    memset(&p, 0, sizeof p);
    p.type = o->type;
    p.label = o->label;
    p.pubkey = pub;
    p.pubkey_len = pub_len;
    p.mode = o->mode;
    if (o->descr != NULL && o->descr[0] != '\0') {
        p.descr = (const uint8_t *)o->descr;
        p.descr_len = strlen(o->descr);
    }
    rc = ehem_key_import(ctx, &p, kid);
    if (rc != EHEM_OK) {
        const ehem_error *e = ehem_last_error(ctx);
        long st = (e != NULL) ? e->http_status : 0;
        hem_tool_report(err, ctx, rc, "keys import");
        if (rc == EHEM_ERR_STATE && st == 409) {
            /* implements: REQ-TOOL-066 / 032 - the device deduplicates by
             * content: the KID is the first 16 bytes of SHA-1 of the key. */
            fprintf(err, "this public key may already be stored (its KID is "
                         "the first 16 bytes of SHA-1 of the key bytes - see "
                         "hem-tool keys list), or the storage is full or "
                         "busy\n");
        } else if (rc == EHEM_ERR_ARG && st == 400) {
            fprintf(err, "the device refused the key: an unsupported TYPE, a "
                         "key of the wrong length or not a valid key of the "
                         "type (see hem-tool keys types %s), or a mode the "
                         "type does not take\n", o->type);
        }
        return hem_tool_fail_exit(ctx, rc, err, HEM_KEYS_USAGE,
                                  HEM_KEYS_RUNTIME);
    }
    fprintf(out, "%s\n", kid);
    return (fflush(out) == 0 && !ferror(out)) ? HEM_KEYS_OK : HEM_KEYS_RUNTIME;
}
