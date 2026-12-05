/*
 * mac_cmd.c — hem-tool `mac gen` / `mac verify` (see mac_cmd.h).
 *
 * implements: REQ-TOOL-057, REQ-TOOL-058
 *
 * Public-API-only (include/ehem/), so the same code drives the real device
 * from main() and the fake transport from the unit tests.
 */
#include "mac_cmd.h"

#include <stdint.h>
#include <string.h>

#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#endif

#include "ehem/auth.h"
#include "ehem/crypto.h"

#include "bytes_arg.h"
#include "cmd_io.h"
#include "ecdh_cmd.h"    /* hem_ecdh_hash_ok, hem_ecdh_peer_args */
#include "keys.h"        /* hem_tool_kid_ok, hem_tool_fprint_b64 / hex */
#include "tool_auth.h"

static FILE *or_stderr(FILE *f) { return (f != NULL) ? f : stderr; }

/* The inputs both subcommands share, checked before any request. */
typedef struct {
    uint8_t     msg[EHEM_SIGN_MSG_MAX];
    size_t      msg_len;
    uint8_t     pub[EHEM_ECDH_PUBKEY_MAX];
    size_t      pub_len;
    const char *alg;        /* NULL for a stored key (the SDK's advice) */
} mac_input;

/* implements: REQ-TOOL-057 / 058 - the key flow, --hash and the message.
 * Returns 0, or HEM_MAC_USAGE after one line on `err`. */
static int mac_inputs(const char *cmd, const hem_mac_opts *o, mac_input *in,
                      FILE *err)
{
    bool peer = (o->peer_kid != NULL || o->peer_pub != NULL);
    bool over = false;

    if (!hem_tool_kid_ok(o->kid)) {
        fprintf(err, "error: '%s' needs a key id KID (exactly 32 hex chars) "
                     "- an HMAC key, or with a peer an ECDH private key\n",
                cmd);
        return HEM_MAC_USAGE;
    }
    if (hem_ecdh_peer_args(cmd, o->peer_kid, o->peer_pub, false, in->pub,
                           &in->pub_len, err) != 0) {
        return HEM_MAC_USAGE;
    }
    if (!peer && o->hash != NULL) {
        fprintf(err, "error: --hash is for the ECDH-derived key (with "
                     "--peer-kid / --peer-pub) - a stored HMAC key's type "
                     "fixes its hash\n");
        return HEM_MAC_USAGE;
    }
    if (peer && o->hash == NULL) {
        fprintf(err, "error: with a peer, '%s' needs --hash H (SHA2-256, "
                     "SHA2-384, SHA2-512, SHA3-256, SHA3-384 or SHA3-512)\n",
                cmd);
        return HEM_MAC_USAGE;
    }
    if (o->hash != NULL && !hem_ecdh_hash_ok(o->hash)) {
        fprintf(err, "error: --hash is SHA2-256, SHA2-384, SHA2-512, "
                     "SHA3-256, SHA3-384 or SHA3-512 (exactly so)\n");
        return HEM_MAC_USAGE;
    }
    in->alg = o->hash;
    if (hem_io_read_all(o->in_path, o->in, in->msg, sizeof in->msg,
                        &in->msg_len, &over) != 0) {
        fprintf(err, "error: cannot read '%s'\n",
                o->in_path != NULL ? o->in_path : "stdin");
        return HEM_MAC_USAGE;
    }
    if (in->msg_len == 0) {
        fprintf(err, "error: empty message - the device rejects a "
                     "zero-length input\n");
        return HEM_MAC_USAGE;
    }
    if (over) {
        fprintf(err, "error: message exceeds the device cap of %d bytes\n",
                EHEM_SIGN_MSG_MAX);
        return HEM_MAC_USAGE;
    }
    return 0;
}

/* The firmware check (when asked) and the login: 0, or the exit code. */
static int mac_connect(ehem_ctx *ctx, const hem_mac_opts *o, FILE *err)
{
    ehem_rc rc;
    int ret = hem_tool_firmware_gate(ctx, o->check_firmware, o->passphrase,
                                     o->mobile, err);
    if (ret != 0) {
        return ret;
    }
    rc = hem_tool_login(ctx, o->passphrase, o->mobile, err);
    if (rc != EHEM_OK) {
        return hem_tool_login_exit(rc, HEM_MAC_USAGE, HEM_MAC_RUNTIME);
    }
    return 0;
}

/* A device 400 names its likely causes (REQ-TOOL-037: still exit 1). */
static void hint_400(ehem_ctx *ctx, ehem_rc rc, FILE *err)
{
    const ehem_error *e = ehem_last_error(ctx);
    if (rc == EHEM_ERR_ARG && e != NULL && e->http_status == 400) {
        fprintf(err, "a field the device does not take: the --hash name, "
                     "the peer's public key (not a point of the key's "
                     "curve), or the message\n");
    }
}

int hem_mac_gen_run(ehem_ctx *ctx, const hem_mac_opts *o)
{
    FILE *out = (o->out != NULL) ? o->out : stdout;
    FILE *err = or_stderr(o->err);
    static mac_input in;
    ehem_mac *m = NULL;
    ehem_rc rc;
    int ret;

    memset(&in, 0, sizeof in);
    if (o->hex && o->raw) {
        fprintf(err, "error: --hex and --raw are mutually exclusive\n");
        return HEM_MAC_USAGE;
    }
    ret = mac_inputs("mac gen", o, &in, err);
    if (ret != 0) {
        return ret;
    }
    ret = mac_connect(ctx, o, err);
    if (ret != 0) {
        return ret;
    }
    rc = ehem_hmac(ctx, o->kid, in.alg, in.msg, in.msg_len, o->peer_kid,
                   in.pub_len > 0 ? in.pub : NULL, in.pub_len, &m);
    if (rc != EHEM_OK) {
        const ehem_error *e = ehem_last_error(ctx);
        hem_tool_report(err, ctx, rc, "mac gen");
        if (rc == EHEM_ERR_DEVICE && e != NULL && e->http_status == 406) {
            /* The device answers every failure of this operation with 406. */
            fprintf(err, "the device cannot tell why: the key %s does not "
                         "exist, is not an HMAC key (AES and SHA1 keys are "
                         "not), or - with a peer - is not an ECDH key of the "
                         "peer's curve or the agreement failed; see hem-tool "
                         "keys pub %s\n", o->kid, o->kid);
        }
        hint_400(ctx, rc, err);
        return hem_tool_fail_exit(ctx, rc, err, HEM_MAC_USAGE,
                                  HEM_MAC_RUNTIME);
    }
    if (o->raw) {
#ifdef _WIN32
        _setmode(_fileno(out), _O_BINARY);
#endif
        fwrite(m->mac, 1, m->mac_len, out);
    } else if (o->hex) {
        hem_tool_fprint_hex(out, m->mac, m->mac_len);
        fputc('\n', out);
    } else {
        hem_tool_fprint_b64(out, m->mac, m->mac_len);
        fputc('\n', out);
    }
    ret = (fflush(out) == 0 && !ferror(out)) ? HEM_MAC_OK : HEM_MAC_RUNTIME;
    ehem_mac_free(m);
    return ret;
}

int hem_mac_verify_run(ehem_ctx *ctx, const hem_mac_opts *o)
{
    FILE *out = (o->out != NULL) ? o->out : stdout;
    FILE *err = or_stderr(o->err);
    static mac_input in;
    uint8_t mac[EHEM_HMAC_MAC_MAX];
    size_t mac_len = 0;
    bool peer = (o->peer_kid != NULL || o->peer_pub != NULL);
    ehem_rc rc;
    int ret;

    memset(&in, 0, sizeof in);
    if (o->mac == NULL) {
        fprintf(err, "error: 'mac verify' needs --mac BYTES - b64:<mac gen's "
                     "output>, hex:<mac gen --hex output> or file:<the mac "
                     "gen --raw file>\n");
        return HEM_MAC_USAGE;
    }
    if (hem_bytes_option("--mac", o->mac, mac, sizeof mac, &mac_len,
                         err) != 0) {
        if (strchr(o->mac, ':') == NULL) {
            /* An output file of mac gen given as is: the forms that read it. */
            fprintf(err, "(the MAC mac gen printed: --mac b64:\"$(cat FILE)\" for "
                         "its base64 line, hex:... for --hex, file:FILE for "
                         "the --raw file)\n");
        }
        return HEM_MAC_USAGE;
    }
    if (mac_len == 0) {
        fprintf(err, "error: --mac is empty\n");
        return HEM_MAC_USAGE;
    }
    ret = mac_inputs("mac verify", o, &in, err);
    if (ret != 0) {
        return ret;
    }
    ret = mac_connect(ctx, o, err);
    if (ret != 0) {
        return ret;
    }
    rc = ehem_hmac_verify(ctx, o->kid, in.alg, in.msg, in.msg_len, mac,
                          mac_len, o->peer_kid,
                          in.pub_len > 0 ? in.pub : NULL, in.pub_len);
    if (rc == EHEM_OK) {
        fprintf(out, "mac: valid\n");
        fflush(out);
        return HEM_MAC_OK;
    }
    if (rc == EHEM_ERR_VERIFY_FAILED) {
        fprintf(err, "mac: NOT valid\n");
        if (peer) {
            /* In the ECDH-derived flow the device also answers false when it
             * could not compute a MAC at all. */
            fprintf(err, "(with a peer the device also says this when it "
                         "could not compute a MAC: a missing or unsuitable "
                         "key or peer)\n");
        }
        return HEM_MAC_NOT_VALID;
    }
    if (rc == EHEM_ERR_NOT_FOUND) {
        fprintf(err, "error: key not found or not an HMAC key: %s (AES and "
                     "SHA1 keys are not HMAC keys)\n", o->kid);
        return HEM_MAC_RUNTIME;
    }
    hem_tool_report(err, ctx, rc, "mac verify");
    hint_400(ctx, rc, err);
    return hem_tool_fail_exit(ctx, rc, err, HEM_MAC_USAGE, HEM_MAC_RUNTIME);
}
