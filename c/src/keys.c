/*
 * keys.c — hem-tool `keys` subcommands + the protected-key classifier.
 *
 * implements: REQ-TOOL-004, REQ-TOOL-005, REQ-TOOL-006, REQ-TOOL-009,
 *             REQ-TOOL-011, REQ-TOOL-033, REQ-TOOL-036
 *
 * Public-API-only (include/ehem/), so the same code drives the real device from
 * main() and the fake transport from the unit test.
 */
#include "keys.h"
#include "tool_auth.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ehem/auth.h"
#include "ehem/keymgmt.h"

/* -------------------------------------------------------------------------- */
/* protected-key classifier (REQ-TOOL-005)                                    */
/* -------------------------------------------------------------------------- */

/* Case-insensitive substring test: does `hay` contain `ndl_lower` (which is
 * already lowercase)? */
static bool ci_contains(const char *hay, const char *ndl_lower)
{
    size_t nlen = strlen(ndl_lower);
    size_t i;

    if (nlen == 0) {
        return true;
    }
    for (i = 0; hay[i] != '\0'; i++) {
        size_t k = 0;
        while (k < nlen && hay[i + k] != '\0' &&
               (char)tolower((unsigned char)hay[i + k]) == ndl_lower[k]) {
            k++;
        }
        if (k == nlen) {
            return true;
        }
    }
    return false;
}

/* implements: REQ-TOOL-005 - the rule constants live here and nowhere else
 * in production code. */
const char HEM_KEY_PAIRING_PREFIX[] = "EXTAID";

bool hem_key_label_is_protected(const char *label)
{
    if (label == NULL) {
        return false;
    }
    /* Exact device TLS material. */
    if (strcmp(label, "TLS PrivateKey") == 0 ||
        strcmp(label, "TLS Certificate") == 0) {
        return true;
    }
    /* Paired phone authenticators (any case, any position). */
    return ci_contains(label, "(android)") || ci_contains(label, "(iphone)");
}

bool hem_key_type_is_system(const char *type)
{
    ehem_key_type_info ti;

    if (type == NULL || ehem_key_type_parse(type, &ti) != EHEM_OK) {
        return false;
    }
    /* The GENERIC_DER role, or the certificate / DER private-key family:
     * the TLS key and certificate, the attestation key and certificate. */
    return (ti.roles & EHEM_KEY_ROLE_GENERIC_DER) != 0 ||
           ti.family == EHEM_KEY_FAMILY_CERT ||
           ti.family == EHEM_KEY_FAMILY_DER_PKEY;
}

bool hem_key_descr_is_pairing(const uint8_t *descr, size_t descr_len)
{
    return descr != NULL && descr_len >= HEM_KEY_PAIRING_PREFIX_LEN &&
           memcmp(descr, HEM_KEY_PAIRING_PREFIX, HEM_KEY_PAIRING_PREFIX_LEN) == 0;
}

bool hem_key_is_protected(const char *label, const char *type,
                          const uint8_t *descr, size_t descr_len)
{
    return hem_key_type_is_system(type) ||
           hem_key_descr_is_pairing(descr, descr_len) ||
           hem_key_label_is_protected(label);
}

bool hem_key_entry_is_protected(const ehem_key_entry *e)
{
    if (e == NULL) {
        return false;
    }
    return hem_key_is_protected(e->label, e->type, e->descr, e->descr_len);
}

/* -------------------------------------------------------------------------- */
/* keys list (REQ-TOOL-004)                                                   */
/* -------------------------------------------------------------------------- */

/* Print one key line: "<indent><kid>  '<label>'  (<type>)<suffix>". */
static void fprint_key(FILE *f, const char *indent, const ehem_key_entry *e,
                       const char *suffix)
{
    fprintf(f, "%s%s  '%s'  (%s)%s\n",
            indent, e->kid, (e->label != NULL) ? e->label : "", e->type,
            (suffix != NULL) ? suffix : "");
}

/* Print the last-error detail recorded on the context (a device 400 adds
 * "the device rejected the request", REQ-TOOL-037). */
static void report(FILE *err, ehem_ctx *ctx, ehem_rc rc, const char *what)
{
    hem_tool_report(err, ctx, rc, what);
}

/* A listed key that could carry a public key: an asymmetric family with a
 * fixed public-key size, and not a GENERIC_DER system record (REQ-TOOL-036). */
static bool could_carry_pubkey(const ehem_key_entry *e)
{
    ehem_key_type_info ti;
    if (e->type == NULL || ehem_key_type_parse(e->type, &ti) != EHEM_OK) {
        return false;
    }
    return ti.pubkey_len > 0 && (ti.roles & EHEM_KEY_ROLE_GENERIC_DER) == 0;
}

int hem_keys_list_run(ehem_ctx *ctx, const hem_keys_opts *o)
{
    FILE *out = (o->out != NULL) ? o->out : stdout;
    FILE *err = (o->err != NULL) ? o->err : stderr;
    ehem_key_page *page = NULL;
    ehem_rc rc;
    size_t i;
    unsigned long protected_count = 0;
    unsigned long with_pk = 0, could_carry = 0;

    /* Login is lazy (no traffic); the list call performs the auth exchange. */
    {
        int fw = hem_tool_firmware_gate(ctx, o->check_firmware, o->passphrase,
                                        o->mobile, err);
        if (fw != 0) {
            return fw;
        }
    }
    rc = hem_tool_login(ctx, o->passphrase, o->mobile, err);
    if (rc != EHEM_OK) {
        return hem_tool_login_exit(rc, HEM_KEYS_USAGE, HEM_KEYS_RUNTIME);
    }

    /* implements: REQ-TOOL-036 - the public-key form of the walk; the same
     * scope (keymgmt:list), the device decides by its pubkey_in_list policy. */
    rc = ehem_key_list_all(ctx, o->pubkey ? EHEM_KEY_LIST_PUBKEY : 0, &page);
    if (rc != EHEM_OK) {
        report(err, ctx, rc, "keys list");
        return hem_tool_fail_exit(ctx, rc, err, HEM_KEYS_USAGE, HEM_KEYS_RUNTIME);
    }

    for (i = 0; i < page->listed; i++) {
        const ehem_key_entry *e = &page->entries[i];
        bool prot = hem_key_entry_is_protected(e);
        if (prot) {
            protected_count++;
        }
        fprint_key(out, "  ", e, prot ? "  [PROTECTED]" : "");
        if (o->pubkey) {
            if (could_carry_pubkey(e)) {
                could_carry++;
            }
            if (e->pubkey != NULL && e->pubkey_len > 0) {
                fprintf(out, "      pubkey: ");
                hem_tool_fprint_b64(out, e->pubkey, e->pubkey_len);
                fputc('\n', out);
                with_pk++;
            }
        }
    }
    if (o->pubkey) {
        fprintf(out, "\n%lu key(s), %lu protected, %lu with a public key\n",
                (unsigned long)page->listed, protected_count, with_pk);
        if (could_carry > 0 && with_pk == 0) {
            fprintf(err, "note: the device returned no public keys - its "
                         "pubkey_in_list policy is off (set only at "
                         "initialisation: init-device --policy "
                         "pubkey_in_list)\n");
        }
    } else {
        fprintf(out, "\n%lu key(s), %lu protected\n",
                (unsigned long)page->listed, protected_count);
    }
    if (page->invalid > 0) {
        /* Records the device could not read (flash CRC) - not listed. */
        fprintf(err, "note: the device skipped %lld unreadable key record(s) "
                     "- a key-storage fault, see hem-tool status\n",
                (long long)page->invalid);
    }

    ehem_key_page_free(page);
    return HEM_KEYS_OK;
}

/* -------------------------------------------------------------------------- */
/* keys pub (REQ-TOOL-007)                                                    */
/* -------------------------------------------------------------------------- */

/* keys.h tags the whole file; the pub-specific point is here.
 * implements: REQ-TOOL-007 */

/* True iff `s` is exactly 32 hex chars (a wire-format kid). Tool-side copy —
 * hem-tool-core is public-API-only, so it cannot borrow the SDK's internal
 * validator; the SDK re-validates anyway (defense in depth). */
bool hem_tool_kid_ok(const char *s)
{
    size_t i;
    if (s == NULL) {
        return false;
    }
    for (i = 0; i < 32; i++) {
        char c = s[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
              (c >= 'A' && c <= 'F'))) {
            return false;
        }
    }
    return s[32] == '\0';
}

/* Emit `raw` to `f` as padded std base64 (RFC 4648). Local, dependency-free —
 * the public SDK API hands back decoded bytes and offers no encoder. */
void hem_tool_fprint_b64(FILE *f, const uint8_t *raw, size_t len)
{
    static const char T[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t i;
    for (i = 0; i + 2 < len; i += 3) {
        uint32_t v = ((uint32_t)raw[i] << 16) | ((uint32_t)raw[i + 1] << 8) |
                     raw[i + 2];
        fprintf(f, "%c%c%c%c", T[(v >> 18) & 63], T[(v >> 12) & 63],
                T[(v >> 6) & 63], T[v & 63]);
    }
    if (len - i == 1) {
        uint32_t v = (uint32_t)raw[i] << 16;
        fprintf(f, "%c%c==", T[(v >> 18) & 63], T[(v >> 12) & 63]);
    } else if (len - i == 2) {
        uint32_t v = ((uint32_t)raw[i] << 16) | ((uint32_t)raw[i + 1] << 8);
        fprintf(f, "%c%c%c=", T[(v >> 18) & 63], T[(v >> 12) & 63],
                T[(v >> 6) & 63]);
    }
}

void hem_tool_fprint_hex(FILE *f, const uint8_t *raw, size_t len)
{
    size_t i;
    for (i = 0; i < len; i++) {
        fprintf(f, "%02x", raw[i]);
    }
}

int hem_keys_pub_run(ehem_ctx *ctx, const hem_keys_pub_opts *o)
{
    FILE *out = (o->out != NULL) ? o->out : stdout;
    FILE *err = (o->err != NULL) ? o->err : stderr;
    ehem_key_details *d = NULL;
    ehem_key_type_info info;
    const uint8_t *material;
    size_t material_len;
    const char *material_name;
    ehem_rc rc;

    if (!hem_tool_kid_ok(o->kid)) {
        fprintf(err, "error: 'keys pub' needs a key id "
                     "(exactly 32 hex chars)\n");
        return HEM_KEYS_USAGE;
    }

    {
        int fw = hem_tool_firmware_gate(ctx, o->check_firmware, o->passphrase,
                                        o->mobile, err);
        if (fw != 0) {
            return fw;
        }
    }
    rc = hem_tool_login(ctx, o->passphrase, o->mobile, err);
    if (rc != EHEM_OK) {
        return hem_tool_login_exit(rc, HEM_KEYS_USAGE, HEM_KEYS_RUNTIME);
    }

    rc = ehem_key_get(ctx, o->kid, &d);
    if (rc == EHEM_ERR_NOT_FOUND) {
        fprintf(err, "error: key not found: %s\n", o->kid);
        return HEM_KEYS_RUNTIME;
    }
    if (rc != EHEM_OK) {
        report(err, ctx, rc, "keys pub");
        return hem_tool_fail_exit(ctx, rc, err, HEM_KEYS_USAGE, HEM_KEYS_RUNTIME);
    }

    if (d->pubkey != NULL) {
        material = d->pubkey;
        material_len = d->pubkey_len;
        material_name = "pubkey";
    } else if (d->der != NULL) {
        material = d->der;
        material_len = d->der_len;
        material_name = "der";
    } else {
        material = NULL;
        material_len = 0;
        material_name = NULL;
    }

    if (o->format == HEM_KEYS_PUB_RAW) {
        /* Pipeline mode: o->out carries the material bytes and NOTHING else. */
        if (material != NULL) {
            fwrite(material, 1, material_len, out);
        } else {
            fprintf(err, "note: %s has no public material (symmetric key)\n",
                    o->kid);
        }
        ehem_key_details_free(d);
        return HEM_KEYS_OK;
    }

    (void)ehem_key_type_parse(d->type, &info);    /* NULLs already excluded */
    fprintf(out, "kid:      %s\n", o->kid);
    if (d->label != NULL) {
        fprintf(out, "label:    %s\n", d->label);
    }
    fprintf(out, "type:     %s\n", d->type);
    fprintf(out, "family:   %s\n", ehem_key_family_str(info.family));
    if (info.modes != 0) {
        fprintf(out, "modes:   ");
        if (info.modes & EHEM_KEY_MODE_EXDSA) {
            fprintf(out, " ExDSA");
        }
        if (info.modes & EHEM_KEY_MODE_ECDH) {
            fprintf(out, " ECDH");
        }
        if (info.modes & EHEM_KEY_MODE_ECDH_RAW) {
            fprintf(out, " ECDH_RAW");
        }
        if (info.modes & EHEM_KEY_MODE_HPKE) {
            fprintf(out, " HPKE");
        }
        fputc('\n', out);
    }
    if (d->created != 0) {
        fprintf(out, "created:  %lld\n", (long long)d->created);
    }
    if (d->updated != 0) {
        fprintf(out, "updated:  %lld\n", (long long)d->updated);
    }
    if (hem_key_type_is_system(d->type) && d->pubkey != NULL) {
        /* A private-key DER record (TLS / attestation key): the device
         * returns only the compressed EC point of it. */
        fprintf(out, "note:     a device system record - only its public EC "
                     "point is shown\n");
    }
    if (material != NULL) {
        fprintf(out, "%s:%s", material_name,
                strcmp(material_name, "der") == 0 ? "      " : "   ");
        if (o->format == HEM_KEYS_PUB_HEX) {
            hem_tool_fprint_hex(out, material, material_len);
        } else {
            hem_tool_fprint_b64(out, material, material_len);
        }
        fprintf(out, "\n");
    } else {
        fprintf(out, "material: (none - symmetric key exports no public "
                     "material)\n");
    }

    ehem_key_details_free(d);
    return HEM_KEYS_OK;
}

/* -------------------------------------------------------------------------- */
/* keys gen (REQ-TOOL-009)                                                    */
/* -------------------------------------------------------------------------- */

/* The six exact mode literals firmware 1.3.x matches (OAS 1.3.1 4742-4765):
 * the device silently ignores a malformed mode and creates the key without
 * the intended flags, so the tool keeps this allowlist (REQ-TOOL-009). */
static const char *const GEN_MODES[] = {
    "ECDH", "ExDSA", "ECDH,ExDSA", "ECDH_RAW", "ECDH_RAW,ExDSA", "HPKE"
};
#define GEN_MODE_COUNT (sizeof GEN_MODES / sizeof GEN_MODES[0])

const char *const *hem_keys_gen_modes(size_t *count)
{
    if (count != NULL) {
        *count = GEN_MODE_COUNT;
    }
    return GEN_MODES;
}

static bool mode_literal_ok(const char *m)
{
    size_t i;
    for (i = 0; i < GEN_MODE_COUNT; i++) {
        if (strcmp(m, GEN_MODES[i]) == 0) {
            return true;
        }
    }
    return false;
}

/* A label of 1..EHEM_KEY_LABEL_MAX printable ASCII bytes (0x20..0x7E). */
static bool label_ok(const char *label)
{
    size_t i, n;
    if (label == NULL) {
        return false;
    }
    n = strlen(label);
    if (n == 0 || n > EHEM_KEY_LABEL_MAX) {
        return false;
    }
    for (i = 0; i < n; i++) {
        unsigned char c = (unsigned char)label[i];
        if (c < 0x20 || c > 0x7e) {
            return false;
        }
    }
    return true;
}

/* The local label / descr checks of keys gen and keys update (exit 2,
 * nothing sent): 1..64 printable label, a descr of at most 128 bytes not
 * starting with the reserved pairing prefix. `label` / `descr` NULL = not
 * given. Returns true when they pass; else one line on `err`. */
static bool fields_ok(const char *label, const char *descr, FILE *err)
{
    if (label != NULL && !label_ok(label)) {
        fprintf(err, "error: --label must be 1..%d printable ASCII "
                     "characters (0x20..0x7E)\n", EHEM_KEY_LABEL_MAX);
        return false;
    }
    if (descr != NULL && strlen(descr) > EHEM_KEY_DESCR_MAX) {
        fprintf(err, "error: --descr must be at most %d bytes\n",
                EHEM_KEY_DESCR_MAX);
        return false;
    }
    if (descr != NULL &&
        hem_key_descr_is_pairing((const uint8_t *)descr, strlen(descr))) {
        fprintf(err, "error: a descr starting with \"%s\" is reserved for the "
                     "paired-authenticator records the device creates\n",
                HEM_KEY_PAIRING_PREFIX);
        return false;
    }
    return true;
}

bool hem_key_fields_ok(const char *label, const char *descr, FILE *err)
{
    return fields_ok(label, descr, err != NULL ? err : stderr);
}

/* A NIST-P/K key created without a mode has no usage flag at all on
 * firmware 1.3.x (it can neither sign nor agree; 1.2.2 gave it ECDH) — so
 * the tool defaults these to HEM_KEYS_GEN_NIST_MODE when --mode is omitted
 * (python OQ-19); every other family sends no mode. */
const char *hem_keys_gen_default_mode(ehem_key_family f)
{
    if (f == EHEM_KEY_FAMILY_SECP256R1 || f == EHEM_KEY_FAMILY_SECP384R1 ||
        f == EHEM_KEY_FAMILY_SECP521R1 || f == EHEM_KEY_FAMILY_SECP256K1) {
        return HEM_KEYS_GEN_NIST_MODE;
    }
    return NULL;
}

int hem_keys_gen_run(ehem_ctx *ctx, const hem_keys_gen_opts *o)
{
    FILE *out = (o->out != NULL) ? o->out : stdout;
    FILE *err = (o->err != NULL) ? o->err : stderr;
    ehem_key_create_params p;
    ehem_key_type_info info;
    const char *mode;
    char kid[EHEM_KID_HEX_SIZE] = {0};
    ehem_rc rc;

    if (o->type == NULL || o->type[0] == '\0') {
        fprintf(err, "error: 'keys gen' needs a key type "
                     "(e.g. ED25519, SECP256R1, AES256 - all of them: "
                     "`hem-tool keys types`)\n");
        return HEM_KEYS_USAGE;
    }
    if (o->label == NULL || o->label[0] == '\0') {
        fprintf(err, "error: 'keys gen' needs --label\n");
        return HEM_KEYS_USAGE;
    }
    if (o->mode != NULL && !mode_literal_ok(o->mode)) {
        fprintf(err, "error: --mode must be one of ECDH, ExDSA, ECDH,ExDSA, "
                     "ECDH_RAW, ECDH_RAW,ExDSA, HPKE (got '%s')\n", o->mode);
        return HEM_KEYS_USAGE;
    }
    if (!fields_ok(o->label, o->descr, err)) {
        return HEM_KEYS_USAGE;
    }

    /* Pick the effective mode. Explicit --mode wins. Otherwise a NIST-P/K key
     * gets ECDH,ExDSA (a NIST key created without a mode has no usage flag),
     * every other family gets no mode (the device ignores it or the type
     * fixes the usage). */
    mode = o->mode;
    if (mode == NULL) {
        (void)ehem_key_type_parse(o->type, &info);
        mode = hem_keys_gen_default_mode(info.family);
        if (mode != NULL) {
            fprintf(err, "note: defaulting --mode to %s for %s "
                         "(firmware 1.3.x gives a NIST key created without a "
                         "mode no usage flag; pass --mode to override)\n",
                    mode, o->type);
        }
    }

    {
        int fw = hem_tool_firmware_gate(ctx, o->check_firmware, o->passphrase,
                                        o->mobile, err);
        if (fw != 0) {
            return fw;
        }
    }
    rc = hem_tool_login(ctx, o->passphrase, o->mobile, err);
    if (rc != EHEM_OK) {
        return hem_tool_login_exit(rc, HEM_KEYS_USAGE, HEM_KEYS_RUNTIME);
    }

    memset(&p, 0, sizeof p);
    p.type = o->type;
    p.label = o->label;
    p.mode = mode;
    if (o->descr != NULL && o->descr[0] != '\0') {
        p.descr = (const uint8_t *)o->descr;
        p.descr_len = strlen(o->descr);
    }

    rc = ehem_key_create(ctx, &p, kid, NULL);
    if (rc != EHEM_OK) {
        long st = ehem_last_error(ctx)->http_status;
        report(err, ctx, rc, "keys gen");
        if (rc == EHEM_ERR_STATE && st == 409) {
            /* implements: REQ-TOOL-032 - the create's 409 is mostly a full
             * user key storage on firmware 1.3.x. */
            fprintf(err, "the key storage is full - delete keys and reclaim "
                         "the space (hem-tool defrag)\n");
        }
        if (rc == EHEM_ERR_DEVICE && st == 500) {
            fprintf(err, "the key may already be stored - check keys list\n");
        }
        return hem_tool_fail_exit(ctx, rc, err, HEM_KEYS_USAGE, HEM_KEYS_RUNTIME);
    }

    fprintf(out, "%s\n", kid);
    return HEM_KEYS_OK;
}

/* -------------------------------------------------------------------------- */
/* keys rm (REQ-TOOL-006)                                                     */
/* -------------------------------------------------------------------------- */

static bool startswith(const char *s, const char *prefix)
{
    return strncmp(s, prefix, strlen(prefix)) == 0;
}

/* Read one line from `f` into `buf` (cap), stripping the trailing newline.
 * Returns false on EOF with no line read. */
static bool read_line(FILE *f, char *buf, size_t cap)
{
    size_t n;
    if (fgets(buf, (int)cap, f) == NULL) {
        buf[0] = '\0';
        return false;
    }
    n = strlen(buf);
    while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r')) {
        buf[--n] = '\0';
    }
    return true;
}

/* Trim surrounding whitespace and lowercase in place. */
static void trim_lower(char *s)
{
    char *p = s;
    size_t n;
    size_t i;
    while (*p != '\0' && isspace((unsigned char)*p)) {
        p++;
    }
    if (p != s) {
        memmove(s, p, strlen(p) + 1);
    }
    n = strlen(s);
    while (n > 0 && isspace((unsigned char)s[n - 1])) {
        s[--n] = '\0';
    }
    for (i = 0; s[i] != '\0'; i++) {
        s[i] = (char)tolower((unsigned char)s[i]);
    }
}

/* Bulk prompt for the regular batch: only a trimmed/lowercased "y" proceeds. */
static bool confirm_bulk(FILE *in, FILE *out, size_t count)
{
    char line[64];
    fprintf(out, "\ndelete %lu regular key(s)? [y/N] ", (unsigned long)count);
    fflush(out);
    if (!read_line(in, line, sizeof line)) {
        return false;                    /* EOF → no */
    }
    trim_lower(line);
    return strcmp(line, "y") == 0;
}

/* Per-key protected prompt: ONLY the literal uppercase "YES" proceeds. */
static bool confirm_protected(FILE *in, FILE *out, const ehem_key_entry *e)
{
    char line[64];
    fprintf(out,
            "\nABOUT TO DELETE PROTECTED DEVICE KEY:\n"
            "  kid:   %s\n  label: '%s'\n  type:  %s\n"
            "This may render the device unreachable or break phone pairing.\n"
            "type 'YES' (uppercase) to confirm, anything else aborts: ",
            e->kid, (e->label != NULL) ? e->label : "", e->type);
    fflush(out);
    if (!read_line(in, line, sizeof line)) {
        return false;                    /* EOF → abort */
    }
    return strcmp(line, "YES") == 0;
}

int hem_keys_rm_run(ehem_ctx *ctx, const hem_keys_rm_opts *o)
{
    FILE *out = (o->out != NULL) ? o->out : stdout;
    FILE *err = (o->err != NULL) ? o->err : stderr;
    FILE *in  = (o->in  != NULL) ? o->in  : stdin;
    ehem_key_page *page = NULL;
    const ehem_key_entry **regular = NULL;
    const ehem_key_entry **prot_exact = NULL;
    const ehem_key_entry **prot_partial = NULL;
    size_t nreg = 0, nexact = 0, npartial = 0;
    size_t reg_fail = 0, prot_fail = 0, prot_skip = 0;
    size_t n, i;
    ehem_rc rc;
    ehem_rc first_fail = EHEM_OK;   /* the first failed delete's rc */
    int exit_code = HEM_KEYS_OK;

    /* Selection: exactly one of --all / --label-prefix. */
    if (o->all && o->prefix_count > 0) {
        fprintf(err, "error: --all and --label-prefix are mutually exclusive\n");
        return HEM_KEYS_USAGE;
    }
    if (!o->all && o->prefix_count == 0) {
        fprintf(err, "error: keys rm needs --all or one or more "
                     "--label-prefix PREFIX\n");
        return HEM_KEYS_USAGE;
    }

    {
        int fw = hem_tool_firmware_gate(ctx, o->check_firmware, o->passphrase,
                                        o->mobile, err);
        if (fw != 0) {
            return fw;
        }
    }
    rc = hem_tool_login(ctx, o->passphrase, o->mobile, err);
    if (rc != EHEM_OK) {
        return hem_tool_login_exit(rc, HEM_KEYS_USAGE, HEM_KEYS_RUNTIME);
    }
    if (!o->dry_run) {
        /* implements: REQ-TOOL-033 - the list and every delete on ONE
         * acquisition (one login, or one push naming both scopes). A dry
         * run only lists: its one scope is acquired on first use. */
        int pret = hem_tool_prefetch(ctx, "keymgmt:list keymgmt:del", err,
                                     HEM_KEYS_RUNTIME);
        if (pret != 0) {
            return pret;
        }
    }
    rc = ehem_key_list_all(ctx, 0, &page);
    if (rc != EHEM_OK) {
        report(err, ctx, rc, "keys list");
        return hem_tool_fail_exit(ctx, rc, err, HEM_KEYS_USAGE, HEM_KEYS_RUNTIME);
    }

    n = page->listed;
    if (n > 0) {
        regular      = malloc(n * sizeof *regular);
        prot_exact   = malloc(n * sizeof *prot_exact);
        prot_partial = malloc(n * sizeof *prot_partial);
        if (regular == NULL || prot_exact == NULL || prot_partial == NULL) {
            free(regular);
            free(prot_exact);
            free(prot_partial);
            ehem_key_page_free(page);
            fprintf(err, "error: out of memory\n");
            return HEM_KEYS_RUNTIME;
        }
    }

    /* Partition (REQ-TOOL-006 §1/§4). A protected key is a target only when a
     * prefix equals its label EXACTLY; a prefix-only hit is warned + skipped.
     * Under --all, protected keys are silently excluded. */
    for (i = 0; i < n; i++) {
        const ehem_key_entry *e = &page->entries[i];
        bool prot = hem_key_entry_is_protected(e);
        if (o->all) {
            if (!prot) {
                regular[nreg++] = e;
            }
        } else {
            bool hit = false, exact = false;
            size_t k;
            if (e->label != NULL) {
                for (k = 0; k < o->prefix_count; k++) {
                    if (startswith(e->label, o->prefixes[k])) {
                        hit = true;
                        if (strcmp(e->label, o->prefixes[k]) == 0) {
                            exact = true;
                        }
                    }
                }
            }
            if (!hit) {
                continue;
            }
            if (!prot) {
                regular[nreg++] = e;
            } else if (exact) {
                prot_exact[nexact++] = e;
            } else {
                prot_partial[npartial++] = e;
            }
        }
    }

    /* Partition report (REQ-TOOL-006 §2). */
    fprintf(out, "%lu key(s) total - ", (unsigned long)n);
    if (o->all) {
        fprintf(out, "ALL keys (excluding protected device keys)\n");
    } else {
        fprintf(out, "keys matching label prefix(es):");
        for (i = 0; i < o->prefix_count; i++) {
            fprintf(out, " '%s'", o->prefixes[i]);
        }
        fprintf(out, "\n");
    }
    fprintf(out,
            "  regular targets:   %lu\n"
            "  protected targets: %lu  (require per-key confirmation)\n"
            "  protected skipped: %lu  (partial-match only)\n",
            (unsigned long)nreg, (unsigned long)nexact, (unsigned long)npartial);

    if (npartial > 0) {
        fprintf(out,
                "\nWARNING: these PROTECTED keys partially match a prefix and are\n"
                "SKIPPED. To remove one, use --label-prefix with its EXACT label:\n");
        for (i = 0; i < npartial; i++) {
            fprint_key(out, "  ! ", prot_partial[i], "");
        }
    }
    if (nreg > 0) {
        fprintf(out, "\nregular keys to delete:\n");
        for (i = 0; i < nreg; i++) {
            fprint_key(out, "  ", regular[i], "");
        }
    }
    if (nexact > 0) {
        fprintf(out, "\nPROTECTED device keys queued for deletion "
                     "(per-key confirmation):\n");
        for (i = 0; i < nexact; i++) {
            fprint_key(out, "  * ", prot_exact[i], "");
        }
    }

    if (nreg == 0 && nexact == 0) {
        fprintf(out, "\nnothing to do\n");
        goto cleanup;
    }
    if (o->dry_run) {
        fprintf(out, "\ndry-run: no keys deleted\n");
        goto cleanup;
    }

    /* Regular deletions behind ONE bulk prompt (--yes skips it). */
    if (nreg > 0) {
        if (!o->assume_yes && !confirm_bulk(in, out, nreg)) {
            fprintf(out, "aborted regular deletion\n");
            if (nexact == 0) {
                exit_code = HEM_KEYS_RUNTIME;   /* user abort, nothing else to do */
                goto cleanup;
            }
            nreg = 0;                           /* fall through to protected keys */
        }
        for (i = 0; i < nreg; i++) {
            const ehem_key_entry *e = regular[i];
            rc = ehem_key_delete(ctx, e->kid);
            if (rc == EHEM_OK) {
                fprintf(out, "deleted %s  '%s'\n",
                        e->kid, (e->label != NULL) ? e->label : "");
            } else {
                reg_fail++;
                if (first_fail == EHEM_OK) {
                    first_fail = rc;
                }
                fprintf(err, "FAILED  %s  '%s': %s\n",
                        e->kid, (e->label != NULL) ? e->label : "",
                        ehem_rc_str(rc));
            }
        }
    }

    /* Protected deletions: ALWAYS interactive; --yes never applies. */
    for (i = 0; i < nexact; i++) {
        const ehem_key_entry *e = prot_exact[i];
        if (!confirm_protected(in, out, e)) {
            prot_skip++;
            fprintf(out, "skipped %s  '%s'\n",
                    e->kid, (e->label != NULL) ? e->label : "");
            continue;
        }
        rc = ehem_key_delete(ctx, e->kid);
        if (rc == EHEM_OK) {
            fprintf(out, "deleted PROTECTED %s  '%s'\n",
                    e->kid, (e->label != NULL) ? e->label : "");
        } else {
            prot_fail++;
            if (first_fail == EHEM_OK) {
                first_fail = rc;
            }
            fprintf(err, "FAILED  PROTECTED %s  '%s': %s\n",
                    e->kid, (e->label != NULL) ? e->label : "", ehem_rc_str(rc));
        }
    }

    fprintf(out, "\ndone: %lu deleted, %lu failed, %lu protected skipped\n",
            (unsigned long)(nreg - reg_fail + nexact - prot_fail - prot_skip),
            (unsigned long)(reg_fail + prot_fail),
            (unsigned long)prot_skip);
    if (nreg - reg_fail + nexact - prot_fail - prot_skip > 0) {
        /* Firmware 1.3.x overwrites a deleted key at once but reuses its
         * space only after a key-storage reclaim. */
        fprintf(out, "note: the space of deleted keys is reused only after a "
                     "key-storage reclaim (hem-tool defrag)\n");
    }
    if (reg_fail > 0 || prot_fail > 0) {
        /* The first failure decides the code: a device state refusal is 16,
         * a mobile timeout / rejection 13 / 14 (REQ-TOOL-032 / 018). */
        exit_code = hem_tool_auth_exit(first_fail, err, HEM_KEYS_RUNTIME);
    }

cleanup:
    free(regular);
    free(prot_exact);
    free(prot_partial);
    ehem_key_page_free(page);
    return exit_code;
}

/* -------------------------------------------------------------------------- */
/* keys update (REQ-TOOL-011)                                                 */
/* -------------------------------------------------------------------------- */

/* Per-key protected prompt for UPDATE: only the literal "YES" proceeds. */
static bool confirm_protected_update(FILE *in, FILE *out, const char *kid,
                                     const ehem_key_details *d,
                                     const char *new_label)
{
    char line[64];
    fprintf(out,
            "\nABOUT TO CHANGE A PROTECTED DEVICE KEY:\n"
            "  kid:       %s\n  label:     '%s'\n  type:      %s\n",
            kid, (d->label != NULL) ? d->label : "",
            (d->type != NULL) ? d->type : "");
    if (new_label != NULL) {
        fprintf(out, "  new label: '%s'\n", new_label);
    }
    fprintf(out,
            "Renaming can remove the protection this key's label provides.\n"
            "type 'YES' (uppercase) to confirm, anything else skips: ");
    fflush(out);
    if (!read_line(in, line, sizeof line)) {
        return false;                    /* EOF → skip */
    }
    return strcmp(line, "YES") == 0;
}

int hem_keys_update_run(ehem_ctx *ctx, const hem_keys_update_opts *o)
{
    FILE *out = (o->out != NULL) ? o->out : stdout;
    FILE *err = (o->err != NULL) ? o->err : stderr;
    FILE *in  = (o->in  != NULL) ? o->in  : stdin;
    ehem_key_details *d = NULL;
    const uint8_t *descr = NULL;
    size_t descr_len = 0;
    ehem_key_descr_op descr_op = EHEM_KEY_DESCR_KEEP;
    char set[96];
    int pret;
    ehem_rc rc;

    if (o->kid == NULL || !hem_tool_kid_ok(o->kid)) {
        fprintf(err, "error: keys update needs a 32-hex-char KID\n");
        return HEM_KEYS_USAGE;
    }
    if (o->label == NULL && o->descr == NULL) {
        fprintf(err, "error: keys update needs --label and / or --descr "
                     "(--descr \"\" removes the descr)\n");
        return HEM_KEYS_USAGE;
    }
    if (o->label != NULL && o->label[0] == '\0') {
        fprintf(err, "error: --label cannot be empty (a label cannot be "
                     "removed)\n");
        return HEM_KEYS_USAGE;
    }
    if (!fields_ok(o->label, (o->descr != NULL && o->descr[0] != '\0')
                                 ? o->descr : NULL, err)) {
        return HEM_KEYS_USAGE;
    }

    {
        int fw = hem_tool_firmware_gate(ctx, o->check_firmware, o->passphrase,
                                        o->mobile, err);
        if (fw != 0) {
            return fw;
        }
    }
    rc = hem_tool_login(ctx, o->passphrase, o->mobile, err);
    if (rc != EHEM_OK) {
        return hem_tool_login_exit(rc, HEM_KEYS_USAGE, HEM_KEYS_RUNTIME);
    }
    /* implements: REQ-TOOL-033 - the get and the update on ONE acquisition
     * (the KID is checked above: 32 hex characters). */
    snprintf(set, sizeof set, "keymgmt:use:%s keymgmt:upd", o->kid);
    pret = hem_tool_prefetch(ctx, set, err, HEM_KEYS_RUNTIME);
    if (pret != 0) {
        return pret;
    }

    /* implements: REQ-TOOL-011 - one record read: its label, type and descr
     * decide (the classifier of REQ-TOOL-005). */
    rc = ehem_key_get(ctx, o->kid, &d);
    if (rc == EHEM_ERR_NOT_FOUND) {
        fprintf(err, "error: no key with kid %s on the device\n", o->kid);
        return HEM_KEYS_RUNTIME;
    }
    if (rc != EHEM_OK) {
        report(err, ctx, rc, "keys update (read)");
        return hem_tool_fail_exit(ctx, rc, err, HEM_KEYS_USAGE, HEM_KEYS_RUNTIME);
    }

    /* Read-only records: withheld - the device would refuse with 409. */
    if (hem_key_type_is_system(d->type)) {
        ehem_key_details_free(d);
        return hem_tool_state_refusal(err, "read-only system record (its "
                                           "label and descr cannot change)");
    }
    if (o->descr != NULL && hem_key_descr_is_pairing(d->descr, d->descr_len)) {
        ehem_key_details_free(d);
        return hem_tool_state_refusal(err, "a pairing's descr is read-only; "
                                           "unpair with hem-tool keys rm");
    }

    if (hem_key_is_protected(d->label, d->type, d->descr, d->descr_len)) {
        /* --yes deliberately ignored: same ritual as keys rm. */
        if (!confirm_protected_update(in, out, o->kid, d, o->label)) {
            fprintf(out, "skipped protected key %s ('%s')\n", o->kid,
                    (d->label != NULL) ? d->label : "");
            ehem_key_details_free(d);
            return HEM_KEYS_OK;
        }
    } else if (o->label != NULL && hem_key_label_is_protected(o->label)) {
        fprintf(err, "warning: the new label classifies this key as "
                     "PROTECTED for later bulk operations (REQ-TOOL-005)\n");
    }
    ehem_key_details_free(d);
    d = NULL;

    /* Firmware 1.3.x updates field by field: no --descr keeps the stored
     * one (nothing sent), --descr "" removes it, anything else replaces it. */
    if (o->descr != NULL) {
        if (o->descr[0] != '\0') {
            descr_op = EHEM_KEY_DESCR_SET;
            descr = (const uint8_t *)o->descr;
            descr_len = strlen(o->descr);
        } else {
            descr_op = EHEM_KEY_DESCR_REMOVE;
        }
    }

    rc = ehem_key_update(ctx, o->kid, o->label, descr_op, descr, descr_len);
    if (rc == EHEM_ERR_NOT_FOUND) {
        fprintf(err, "error: no key with kid %s on the device\n", o->kid);
        return HEM_KEYS_RUNTIME;
    }
    if (rc != EHEM_OK) {
        report(err, ctx, rc, "keys update");
        return hem_tool_fail_exit(ctx, rc, err, HEM_KEYS_USAGE, HEM_KEYS_RUNTIME);
    }
    fprintf(err, "updated %s:%s%s%s%s\n", o->kid,
            o->label != NULL ? " label '" : "",
            o->label != NULL ? o->label : "",
            o->label != NULL ? "'" : "",
            descr_op == EHEM_KEY_DESCR_SET ? " descr set"
            : descr_op == EHEM_KEY_DESCR_REMOVE ? " descr removed" : "");
    fprintf(err, "note: firmware 1.3.x lists an updated key at the end of "
                 "keys list\n");
    return HEM_KEYS_OK;
}
