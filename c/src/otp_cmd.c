/*
 * otp_cmd.c — hem-tool `otp code`, `otp verify`, `otp derive` (see
 * otp_cmd.h).
 *
 * implements: REQ-TOOL-048, REQ-TOOL-049, REQ-TOOL-050
 *
 * Public-API-only (include/ehem/), so the same code drives the real device
 * from main() and the fake transport from the unit tests.
 */
#include "otp_cmd.h"

#include <stdint.h>
#include <string.h>

#include "ehem/auth.h"
#include "ehem/crypto.h"
#include "ehem/keymgmt.h"

#include "bytes_arg.h"
#include "cmd_io.h"
#include "keys.h"        /* hem_tool_kid_ok, hem_key_fields_ok */
#include "prompt.h"
#include "secret_out.h"  /* hem_tool_wipe */
#include "tool_auth.h"

static FILE *or_stderr(FILE *f) { return (f != NULL) ? f : stderr; }

/* A decimal number: digits only (no sign, blank or '+'), at most `max`. */
static bool parse_u64(const char *s, uint64_t max, uint64_t *out)
{
    uint64_t v = 0;
    size_t i;
    if (s == NULL || s[0] == '\0' || strlen(s) > 20) {
        return false;
    }
    for (i = 0; s[i] != '\0'; i++) {
        unsigned d;
        if (s[i] < '0' || s[i] > '9') {
            return false;
        }
        d = (unsigned)(s[i] - '0');
        if (v > (max - d) / 10u) {
            return false;
        }
        v = v * 10u + d;
    }
    *out = v;
    return true;
}

/* implements: REQ-TOOL-048 - the parameters, every one checked before any
 * request: --counter selects HOTP and excludes --time / --period. Returns 0,
 * or HEM_OTP_USAGE after one line on `err`. */
static int otp_params(const char *cmd, const hem_otp_opts *o,
                      ehem_otp_params *p, FILE *err)
{
    uint64_t v;

    memset(p, 0, sizeof *p);
    if (!hem_tool_kid_ok(o->kid)) {
        fprintf(err, "error: '%s' needs a key id KID (exactly 32 hex chars) "
                     "- a SHA1 key (an OTP seed)\n", cmd);
        return HEM_OTP_USAGE;
    }
    if (o->counter != NULL) {
        if (o->time != NULL || o->period != NULL) {
            fprintf(err, "error: --counter (HOTP) does not combine with "
                         "--time / --period (TOTP)\n");
            return HEM_OTP_USAGE;
        }
        if (!parse_u64(o->counter, HEM_OTP_U53_MAX, &v)) {
            fprintf(err, "error: --counter is a decimal number, "
                         "0..9007199254740991 (2^53 - 1)\n");
            return HEM_OTP_USAGE;
        }
        p->mode = EHEM_OTP_HOTP;
        p->counter = v;
    } else {
        p->mode = EHEM_OTP_TOTP;
        if (o->time != NULL) {
            if (strcmp(o->time, "now") == 0) {
                time_t t = (o->clock != NULL) ? o->clock() : time(NULL);
                if (t < 0) {
                    fprintf(err, "error: --time now: the host clock cannot "
                                 "be read\n");
                    return HEM_OTP_USAGE;
                }
                v = (uint64_t)t;
            } else if (!parse_u64(o->time, HEM_OTP_U53_MAX, &v)) {
                fprintf(err, "error: --time is a Unix time in decimal "
                             "seconds (0..2^53 - 1) or 'now'\n");
                return HEM_OTP_USAGE;
            }
            p->use_time = 1;
            p->time = v;
        }
        if (o->period != NULL) {
            if (!parse_u64(o->period, 300u, &v) || v < 15u) {
                fprintf(err, "error: --period is the TOTP step length in "
                             "seconds, 15..300\n");
                return HEM_OTP_USAGE;
            }
            p->period = (unsigned)v;
        }
    }
    if (o->digits != NULL) {
        if (strcmp(o->digits, "6") != 0 && strcmp(o->digits, "8") != 0) {
            fprintf(err, "error: --digits is 6 or 8\n");
            return HEM_OTP_USAGE;
        }
        p->digits = (unsigned)(o->digits[0] - '0');
    }
    return 0;
}

/* The firmware check (when asked) and the login: 0, or the exit code. */
static int otp_connect(ehem_ctx *ctx, const char *passphrase, bool mobile,
                       bool check_firmware, FILE *err)
{
    ehem_rc rc;
    {
        int ret = hem_tool_firmware_gate(ctx, check_firmware, passphrase,
                                         mobile, err);
        if (ret != 0) {
            return ret;
        }
    }
    rc = hem_tool_login(ctx, passphrase, mobile, err);
    if (rc != EHEM_OK) {
        return hem_tool_login_exit(rc, HEM_OTP_USAGE, HEM_OTP_RUNTIME);
    }
    return 0;
}

/* A failed generate / verify: the message and the exit code. */
static int otp_fail(ehem_ctx *ctx, ehem_rc rc, const char *what,
                    const char *kid, const ehem_otp_params *p,
                    unsigned window, FILE *err)
{
    const ehem_error *e;
    if (rc == EHEM_ERR_NOT_FOUND) {
        fprintf(err, "error: key not found: %s\n", kid);
        return HEM_OTP_RUNTIME;
    }
    hem_tool_report(err, ctx, rc, what);
    e = ehem_last_error(ctx);
    if (e != NULL && e->http_status == 400) {
        fprintf(err, "%s must be a SHA1 key (an OTP seed: hem-tool otp "
                     "derive, or keys gen SHA1)\n", kid);
    }
    if (rc == EHEM_ERR_STATE && p->mode == EHEM_OTP_TOTP && !p->use_time) {
        fprintf(err, "if the device clock is not set: run hem-tool checkin, "
                     "or pass --time now\n");
    }
    if (rc == EHEM_ERR_PROTOCOL) {
        uint64_t top = (p->mode == EHEM_OTP_HOTP)
                           ? p->counter + window
                           : (p->use_time ? p->time / (p->period != 0
                                                           ? p->period : 30u)
                                          : 0u);
        if (top > 2147483647u) {
            fprintf(err, "note: firmware 1.3.1 may misreport a step above "
                         "2^31 - 1 - keep counter + window below 2^31\n");
        }
    }
    return hem_tool_fail_exit(ctx, rc, err, HEM_OTP_USAGE, HEM_OTP_RUNTIME);
}

int hem_otp_code_run(ehem_ctx *ctx, const hem_otp_opts *o)
{
    FILE *out = (o->out != NULL) ? o->out : stdout;
    FILE *err = or_stderr(o->err);
    ehem_otp_params p;
    char code[EHEM_OTP_CODE_SIZE];
    uint64_t step = 0;
    ehem_rc rc;
    int ret;

    ret = otp_params("otp code", o, &p, err);
    if (ret != 0) {
        return ret;
    }
    ret = otp_connect(ctx, o->passphrase, o->mobile, o->check_firmware, err);
    if (ret != 0) {
        return ret;
    }
    memset(code, 0, sizeof code);
    rc = ehem_otp_generate(ctx, o->kid, &p, code, &step);
    if (rc != EHEM_OK) {
        hem_tool_wipe(code, sizeof code);
        return otp_fail(ctx, rc, "otp code", o->kid, &p, 0, err);
    }
    /* The code alone on stdout (a script reads it); what it is for on
     * stderr - never the code itself. */
    fprintf(out, "%s\n", code);
    fflush(out);
    hem_tool_wipe(code, sizeof code);
    if (p.mode == EHEM_OTP_HOTP) {
        fprintf(err, "HOTP counter %llu\n", (unsigned long long)step);
    } else if (p.use_time) {
        fprintf(err, "TOTP step %llu (period %u s, time %llu)\n",
                (unsigned long long)step, p.period != 0 ? p.period : 30u,
                (unsigned long long)p.time);
    } else {
        fprintf(err, "TOTP step %llu (period %u s, device clock)\n",
                (unsigned long long)step, p.period != 0 ? p.period : 30u);
    }
    return HEM_OTP_OK;
}

/* One line from `f` into buf: the ending (LF, CR LF) removed. 0, or -1 at
 * the end of input with nothing read or for a line that does not fit. */
static int read_code_line(FILE *f, char *buf, size_t cap)
{
    size_t n;
    if (fgets(buf, (int)cap, f) == NULL) {
        buf[0] = '\0';
        return -1;
    }
    n = strlen(buf);
    if (n > 0 && buf[n - 1] == '\n') {
        buf[--n] = '\0';
    } else if (!feof(f)) {
        return -1;                       /* longer than any code */
    }
    if (n > 0 && buf[n - 1] == '\r') {
        buf[--n] = '\0';
    }
    return 0;
}

/* implements: REQ-TOOL-049 - the code comes from --in FILE or stdin (a
 * hidden prompt on a terminal), never from the command line; exactly
 * `digits` decimal digits. 0, or HEM_OTP_USAGE after one line on `err`
 * (the code is never printed). */
static int read_code(const hem_otp_opts *o, unsigned digits, char *code,
                     size_t cap, FILE *err)
{
    char buf[32];
    int bad = 0;
    size_t i, n;

    if (o->in_path != NULL) {
        FILE *f = fopen(o->in_path, "rb");
        if (f == NULL) {
            fprintf(err, "error: --in: cannot read '%s'\n", o->in_path);
            return HEM_OTP_USAGE;
        }
        bad = read_code_line(f, buf, sizeof buf) != 0;
        fclose(f);
    } else {
        hem_prompt pr;
        hem_prompt_init(&pr, o->in != NULL ? o->in : stdin, err, err);
        if (hem_prompt_is_tty(&pr)) {
            bad = hem_prompt_secret(&pr, "OTP code: ", buf, sizeof buf) !=
                  HEM_PROMPT_OK;
        } else {
            bad = read_code_line(pr.in, buf, sizeof buf) != 0;
        }
    }
    n = strlen(buf);
    if (!bad && n != digits) {
        bad = 1;
    }
    for (i = 0; !bad && i < n; i++) {
        bad = buf[i] < '0' || buf[i] > '9';
    }
    if (bad || n + 1 > cap) {
        hem_tool_wipe(buf, sizeof buf);
        fprintf(err, "error: the OTP code must be exactly %u decimal digits - "
                     "the first line of stdin or of --in FILE\n", digits);
        return HEM_OTP_USAGE;
    }
    memcpy(code, buf, n + 1);
    hem_tool_wipe(buf, sizeof buf);
    return 0;
}

int hem_otp_verify_run(ehem_ctx *ctx, const hem_otp_opts *o)
{
    FILE *out = (o->out != NULL) ? o->out : stdout;
    FILE *err = or_stderr(o->err);
    ehem_otp_params p;
    char code[EHEM_OTP_CODE_SIZE];
    uint64_t window = HEM_OTP_DEFAULT_WINDOW, last = 0, step = 0;
    bool has_last = o->last_step != NULL;
    ehem_rc rc;
    int ret;

    ret = otp_params("otp verify", o, &p, err);
    if (ret != 0) {
        return ret;
    }
    if (o->window != NULL &&
        !parse_u64(o->window, EHEM_OTP_WINDOW_MAX, &window)) {
        fprintf(err, "error: --window is 0..%d steps\n", EHEM_OTP_WINDOW_MAX);
        return HEM_OTP_USAGE;
    }
    if (has_last && !parse_u64(o->last_step, HEM_OTP_U53_MAX, &last)) {
        fprintf(err, "error: --last-step is the step of the last accepted "
                     "code, a decimal number 0..2^53 - 1\n");
        return HEM_OTP_USAGE;
    }
    /* The code is read and checked before any request: a bad one never
     * costs a login or a push (REQ-TOOL-033). */
    memset(code, 0, sizeof code);
    ret = read_code(o, p.digits != 0 ? p.digits : 6u, code, sizeof code, err);
    if (ret != 0) {
        return ret;
    }
    ret = otp_connect(ctx, o->passphrase, o->mobile, o->check_firmware, err);
    if (ret != 0) {
        hem_tool_wipe(code, sizeof code);
        return ret;
    }
    rc = ehem_otp_verify(ctx, o->kid, &p, code, (unsigned)window, &step);
    hem_tool_wipe(code, sizeof code);
    if (rc == EHEM_ERR_VERIFY_FAILED) {
        fprintf(err, "code does not match within the window\n");
        return HEM_OTP_VERIFY_EXIT_MISMATCH;
    }
    if (rc != EHEM_OK) {
        return otp_fail(ctx, rc, "otp verify", o->kid, &p, (unsigned)window,
                        err);
    }
    /* REPLAY PROTECTION IS THE HOST'S (the device keeps no replay state):
     * a match not after the caller's last accepted step is refused. */
    if (has_last && step <= last) {
        fprintf(err, "code already used: step %llu is not after the last "
                     "accepted step %llu\n", (unsigned long long)step,
                (unsigned long long)last);
        return HEM_OTP_VERIFY_EXIT_REPLAY;
    }
    fprintf(out, "step: %llu\n", (unsigned long long)step);
    fflush(out);
    if (p.mode == EHEM_OTP_HOTP) {
        fprintf(err, "code verified at HOTP counter %llu - the next code is "
                     "for counter %llu\n", (unsigned long long)step,
                (unsigned long long)(step + 1u));
    } else {
        fprintf(err, "code verified at TOTP step %llu\n",
                (unsigned long long)step);
    }
    return HEM_OTP_OK;
}

/* --- otp derive ----------------------------------------------------------- */

void hem_otp_derive_help(FILE *f)
{
    fprintf(f,
        "\nThe device derives the 20-byte seed by a public recipe, so the peer\n"
        "computes the same one (hem-tool never sees it):\n"
        "  seed = HKDF-SHA512(salt, IKM, info = \"encedo-derive:v1:sha1\", "
        "L = 20)\n"
        "  IKM  = the ECDH shared secret with the peer (the x-coordinate for\n"
        "         the NIST curves, the RFC 7748 output for X25519 / X448), or\n"
        "         - without a peer - the secret of the HMAC SHA2 parent\n"
        "  KID  = the first 16 bytes of SHA-1(seed), printed in hex: the peer\n"
        "         checks its seed against it\n"
        "An authenticator app takes the seed as the base32 secret of an\n"
        "otpauth:// URI. keys gen SHA1 makes a random seed instead, which no\n"
        "one outside the device knows. One seed per salt: the same parent,\n"
        "peer and salt give the same key again (exit 16: already stored).\n");
    hem_bytes_help(f);
}

int hem_otp_derive_run(ehem_ctx *ctx, const hem_otp_derive_opts *o)
{
    FILE *out = (o->out != NULL) ? o->out : stdout;
    FILE *err = or_stderr(o->err);
    uint8_t peer[EHEM_ECDH_PUBKEY_MAX], salt[EHEM_HKDF_SALT_MAX];
    size_t peer_len = 0, salt_len = 0;
    ehem_key_derive_params p;
    char kid_out[EHEM_KID_HEX_SIZE];
    ehem_rc rc;
    int ret;

    if (!hem_tool_kid_ok(o->kid)) {
        fprintf(err, "error: 'otp derive' needs the parent key id KID "
                     "(exactly 32 hex chars)\n");
        return HEM_OTP_USAGE;
    }
    if (o->label == NULL) {
        fprintf(err, "error: 'otp derive' needs --label LABEL (the new SHA1 "
                     "key's label)\n");
        return HEM_OTP_USAGE;
    }
    if (!hem_key_fields_ok(o->label, o->descr, err)) {
        return HEM_OTP_USAGE;
    }
    if (o->peer_pub != NULL && o->peer_kid != NULL) {
        fprintf(err, "error: --peer-pub and --peer-kid are mutually exclusive "
                     "(one peer)\n");
        return HEM_OTP_USAGE;
    }
    if (o->peer_kid != NULL && !hem_tool_kid_ok(o->peer_kid)) {
        fprintf(err, "error: --peer-kid is a key id (exactly 32 hex chars)\n");
        return HEM_OTP_USAGE;
    }
    if (o->peer_pub != NULL) {
        bool over = false;
        if (hem_io_read_all(o->peer_pub, NULL, peer, sizeof peer, &peer_len,
                            &over) != 0) {
            fprintf(err, "error: --peer-pub: cannot read '%s'\n", o->peer_pub);
            return HEM_OTP_USAGE;
        }
        if (over || peer_len == 0) {
            fprintf(err, "error: --peer-pub: the file must hold the raw public "
                         "key, 1..%d bytes (the form of keys pub --raw)\n",
                    EHEM_ECDH_PUBKEY_MAX);
            return HEM_OTP_USAGE;
        }
    }
    if (hem_bytes_option("--salt", o->salt, salt, sizeof salt, &salt_len,
                         err) != 0) {
        return HEM_OTP_USAGE;
    }
    if (o->salt != NULL && salt_len == 0) {
        fprintf(err, "error: --salt must be 1..%d bytes (omit it for no "
                     "salt)\n", EHEM_HKDF_SALT_MAX);
        return HEM_OTP_USAGE;
    }

    ret = otp_connect(ctx, o->passphrase, o->mobile, o->check_firmware, err);
    if (ret != 0) {
        return ret;
    }
    memset(&p, 0, sizeof p);
    p.kid = o->kid;
    p.label = o->label;
    p.type = "SHA1";
    p.ext_kid = o->peer_kid;
    if (peer_len > 0) {
        p.pubkey = peer;
        p.pubkey_len = peer_len;
    }
    if (o->descr != NULL && o->descr[0] != '\0') {
        p.descr = (const uint8_t *)o->descr;
        p.descr_len = strlen(o->descr);
    }
    if (salt_len > 0) {
        p.hkdf_salt = salt;
        p.hkdf_salt_len = salt_len;
    }
    rc = ehem_key_derive(ctx, &p, kid_out, NULL);
    if (rc != EHEM_OK) {
        const ehem_error *e = ehem_last_error(ctx);
        long http = (e != NULL) ? e->http_status : 0;
        hem_tool_report(err, ctx, rc, "otp derive");
        if (rc == EHEM_ERR_DEVICE && http == 406) {
            fprintf(err, "the parent cannot derive: not a private ECDH key of "
                         "the peer's curve (an HPKE-only or imported key "
                         "cannot), a peer key of the wrong size or not on the "
                         "curve, or - without a peer - not an HMAC "
                         "SHA2-256/384/512 key\n");
        } else if (rc == EHEM_ERR_DEVICE && http == 500) {
            fprintf(err, "the device ran out of memory for its answer - the "
                         "seed IS stored: see hem-tool keys list\n");
        } else if (rc == EHEM_ERR_STATE) {
            fprintf(err, "the seed already exists (the same parent, peer and "
                         "salt give the same key - see keys list) or the key "
                         "storage is full\n");
        }
        return hem_tool_fail_exit(ctx, rc, err, HEM_OTP_USAGE,
                                  HEM_OTP_RUNTIME);
    }
    fprintf(out, "%s\n", kid_out);
    fflush(out);
    fprintf(err, "SHA1 seed derived from %s: seed = HKDF-SHA512(salt, IKM, "
                 "\"encedo-derive:v1:sha1\", 20);\n"
                 "the KID is the first 16 bytes of SHA-1(seed) - see hem-tool "
                 "help otp derive\n",
            (o->peer_pub != NULL || o->peer_kid != NULL)
                ? "the ECDH agreement with the peer"
                : "the HMAC parent's secret");
    return HEM_OTP_OK;
}
