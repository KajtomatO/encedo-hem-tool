/*
 * test_keys_live.c - live `keys gen`, `keys list [--pubkey]`, `keys pub`,
 * `keys update` and `keys import` through hem-tool-core on the configured
 * device (hem_live.h), policy-aware.
 *
 * verifies: REQ-TOOL-009 (live: keys gen ED25519 / SECP256R1 - the default
 *           mode ECDH,ExDSA noted on stderr - / AES256 print a 32-hex kid),
 *           REQ-TOOL-004 (live: keys list shows each new kid with its label
 *           and type and the summary line),
 *           REQ-TOOL-036 (live: keys list --pubkey - with the device policy
 *           pubkey_in_list each asymmetric key's `pubkey:` line equals the
 *           one `keys pub` prints and the summary counts them; without it
 *           no `pubkey:` line, the stderr note naming pubkey_in_list),
 *           REQ-TOOL-007 (live: keys pub - kid / type / family lines and the
 *           public key; an AES key "material: (none"),
 *           REQ-TOOL-011 (live: keys update --label with --descr renames
 *           the key in the list; --descr "" alone and a later label-only
 *           update exit 0 and the list keeps the new label),
 *           REQ-TOOL-066 (live: keys import SECP256R1 of a stored pair's
 *           `keys pub --raw` bytes -> exit 16 with the same-key hint (one
 *           record per public key); after the pair is deleted the import
 *           prints a kid, `verify` with it accepts a signature the pair
 *           made, and the same key again -> exit 16)
 */
#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <cmocka.h>

#include "hem_live.h"
#include "keys.h"
#include "sign.h"
#include "verify_cmd.h"

/* `keys list [--pubkey]`: the stdout text (caller frees). */
static char *keys_list(bool pubkey, char **err_text)
{
    hl_run r;
    hem_keys_opts o;
    char *text;
    int rc;

    hl_begin(&r, NULL, 0);
    memset(&o, 0, sizeof o);
    o.passphrase = hl_pw();
    o.pubkey = pubkey;
    o.out = r.out;
    o.err = r.err;
    o.check_firmware = true;
    rc = hem_keys_list_run(r.ctx, &o);
    hl_end(&r, pubkey ? "keys list --pubkey" : "keys list", rc, HEM_KEYS_OK);
    text = r.out_text;
    r.out_text = NULL;
    if (err_text != NULL) {
        *err_text = r.err_text;
        r.err_text = NULL;
    }
    hl_done(&r);
    return text;
}

/* `keys pub KID`: the stdout text (caller frees). */
static char *keys_pub(const char *kid)
{
    hl_run r;
    hem_keys_pub_opts o;
    char *text;
    int rc;

    hl_begin(&r, NULL, 0);
    memset(&o, 0, sizeof o);
    o.passphrase = hl_pw();
    o.kid = kid;
    o.out = r.out;
    o.err = r.err;
    o.check_firmware = true;
    rc = hem_keys_pub_run(r.ctx, &o);
    hl_end(&r, "keys pub", rc, HEM_KEYS_OK);
    text = r.out_text;
    r.out_text = NULL;
    hl_done(&r);
    return text;
}

/* The `pubkey:` line after the line of `kid` in a --pubkey listing, or
 * NULL (buf filled) when the next line is not one. */
static const char *listed_pubkey(const char *list, const char *kid, char *buf,
                                 size_t cap)
{
    const char *p = strstr(list, kid);
    const char *nl;

    assert_non_null(p);
    nl = strchr(p, '\n');
    if (nl == NULL) {
        return NULL;
    }
    nl++;
    while (*nl == ' ') {
        nl++;
    }
    if (strncmp(nl, "pubkey: ", 8) != 0) {
        return NULL;
    }
    hl_first_line(nl + 8, buf, cap);
    return buf;
}

static void test_gen_list_pub(void **state)
{
    char ed[EHEM_KID_HEX_SIZE], p256[EHEM_KID_HEX_SIZE], aes[EHEM_KID_HEX_SIZE];
    char *list, *err, *pub;
    char listed[256], shown[256];
    unsigned policy = hl_policy();
    (void)state;

    hl_keygen("ED25519", NULL, ed);
    hl_keygen("SECP256R1", NULL, p256);
    hl_keygen("AES256", NULL, aes);

    /* keys pub: the summary and the public key. */
    pub = keys_pub(p256);
    hl_expect_in(pub, "type:");
    hl_expect_in(pub, "family:");
    hl_expect_in(pub, "ExDSA");      /* the default mode ECDH,ExDSA */
    hl_field(pub, "pubkey", shown, sizeof shown);
    free(pub);
    pub = keys_pub(aes);
    hl_expect_in(pub, "material: (none");
    free(pub);

    /* keys list: every new kid, the summary. */
    list = keys_list(false, NULL);
    hl_expect_in(list, ed);
    hl_expect_in(list, p256);
    hl_expect_in(list, aes);
    hl_expect_in(list, "EHEMTEST-");
    hl_expect_in(list, " key(s), ");
    assert_null(strstr(list, "pubkey: "));
    free(list);

    /* keys list --pubkey: the device's pubkey_in_list policy decides. */
    list = keys_list(true, &err);
    hl_expect_in(list, "with a public key");
    if ((policy & EHEM_POLICY_PUBKEY_IN_LIST) != 0) {
        assert_non_null(listed_pubkey(list, p256, listed, sizeof listed));
        assert_string_equal(listed, shown);
        assert_non_null(listed_pubkey(list, ed, listed, sizeof listed));
        assert_null(listed_pubkey(list, aes, listed, sizeof listed));
        assert_null(strstr(err, "pubkey_in_list policy is off"));
        printf("  policy pubkey_in_list: the listed P-256 pubkey equals keys pub\n");
    } else {
        assert_null(strstr(list, "pubkey: "));
        hl_expect_in(err, "pubkey_in_list policy is off");
        printf("  policy without pubkey_in_list: no pubkey lines, the note shown\n");
    }
    free(list);
    free(err);
}

static void keys_update(const char *kid, const char *label, const char *descr,
                        char **err_text)
{
    hl_run r;
    hem_keys_update_opts o;
    int rc;

    hl_begin(&r, NULL, 0);
    memset(&o, 0, sizeof o);
    o.passphrase = hl_pw();
    o.kid   = kid;
    o.label = label;
    o.descr = descr;
    o.out   = r.out;
    o.err   = r.err;
    o.in    = r.in;
    o.check_firmware = true;
    rc = hem_keys_update_run(r.ctx, &o);
    hl_end(&r, "keys update", rc, HEM_KEYS_OK);
    *err_text = r.err_text;
    r.err_text = NULL;
    hl_done(&r);
}

static void test_update(void **state)
{
    char kid[EHEM_KID_HEX_SIZE];
    char label[48], line[160];
    char *err, *list;
    (void)state;

    hl_keygen("ED25519", NULL, kid);
    ehem_test_label(label, sizeof label);
    strcat(label, "-renamed");

    keys_update(kid, label, "ehemtest-descr", &err);
    free(err);
    list = keys_list(false, NULL);
    snprintf(line, sizeof line, "%s  '%s'", kid, label);
    hl_expect_in(list, line);
    free(list);

    /* --descr "" removes the descr; a label-only update keeps the rest. */
    keys_update(kid, NULL, "", &err);
    free(err);
    keys_update(kid, label, NULL, &err);
    free(err);
    list = keys_list(false, NULL);
    hl_expect_in(list, line);
    free(list);
}

static int keys_import(const char *path, char *kid_out)
{
    hl_run r;
    hem_keys_import_opts o;
    char label[48];
    int rc;

    ehem_test_label(label, sizeof label);
    hl_begin(&r, NULL, 0);
    memset(&o, 0, sizeof o);
    o.passphrase = hl_pw();
    o.type    = "SECP256R1";
    o.label   = label;
    o.mode    = "ExDSA";
    o.in_path = path;
    o.out = r.out;
    o.err = r.err;
    o.in  = r.in;
    o.check_firmware = true;
    rc = hem_keys_import_run(r.ctx, &o);
    if (rc == HEM_KEYS_OK) {
        hl_end(&r, "keys import", rc, HEM_KEYS_OK);
        hl_first_line(r.out_text, kid_out, EHEM_KID_HEX_SIZE);
        ehem_test_track(&hl_g.reg, kid_out);
    } else {
        hl_end(&r, "keys import (again)", rc, 16);
        hl_expect_in(r.err_text, "may already be stored");
    }
    hl_done(&r);
    return rc;
}

static void test_import_and_verify(void **state)
{
    char kid[EHEM_KID_HEX_SIZE], imp[EHEM_KID_HEX_SIZE], unused[EHEM_KID_HEX_SIZE];
    uint8_t pub[200];
    size_t n;
    const char *pub_path, *msg_path;
    static const char msg[] = "hem-tool live: keys import + verify";
    char sig[256], sigarg[300];
    hl_run r;
    ehem_ctx *ctx;
    int rc;
    (void)state;

    /* A key pair signs; its public key becomes an external one: the pair is
     * deleted first - the device keeps one record per public key (the KID
     * is SHA-1 of the key bytes), so importing a stored pair's own public
     * key is the 409 "already stored". */
    hl_keygen("SECP256R1", "ExDSA", kid);
    n = hl_pub_raw(kid, pub, sizeof pub);
    pub_path = hl_file("p256pub", pub, n);
    msg_path = hl_file("msg", msg, sizeof msg - 1);
    {
        hem_sign_opts o;
        hl_begin(&r, NULL, 0);
        memset(&o, 0, sizeof o);
        o.passphrase = hl_pw();
        o.kid = kid;
        o.in_path = msg_path;
        o.out = r.out;
        o.err = r.err;
        o.check_firmware = true;
        rc = hem_sign_run(r.ctx, &o);
        hl_end(&r, "sign (the key pair)", rc, HEM_SIGN_OK);
        hl_first_line(r.out_text, sig, sizeof sig);
        hl_done(&r);
    }
    /* While the pair is stored, its public key is "already stored". */
    assert_int_equal(keys_import(pub_path, unused), 16);

    ctx = hl_ctx();
    assert_int_equal(ehem_login(ctx, hl_pw()), EHEM_OK);
    assert_int_equal(ehem_key_delete(ctx, kid), EHEM_OK);
    ehem_test_untrack(&hl_g.reg, kid);
    ehem_ctx_destroy(ctx);

    assert_int_equal(keys_import(pub_path, imp), HEM_KEYS_OK);
    assert_int_equal((int)strlen(imp), 32);
    printf("  keys import: kid %s the deleted pair's\n",
           strcmp(imp, kid) == 0 ? "equals" : "differs from");

    /* The imported public key verifies the pair's signature. */
    snprintf(sigarg, sizeof sigarg, "b64:%s", sig);
    {
        hem_verify_opts o;
        hl_begin(&r, NULL, 0);
        memset(&o, 0, sizeof o);
        o.passphrase = hl_pw();
        o.kid = imp;
        o.sig = sigarg;
        o.in_path = msg_path;
        o.out = r.out;
        o.err = r.err;
        o.check_firmware = true;
        rc = hem_verify_run(r.ctx, &o);
        hl_end(&r, "verify (the imported key)", rc, HEM_VERIFY_OK);
        hl_expect_in(r.out_text, "signature: valid");
        hl_done(&r);
    }

    /* The same key again: the device's 409, exit 16 with the hint. */
    assert_int_equal(keys_import(pub_path, unused), 16);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_gen_list_pub),
        cmocka_unit_test(test_update),
        cmocka_unit_test(test_import_and_verify),
    };

    hl_require_integration("test_keys_live");
    return HL_RUN_GROUP(tests);
}
