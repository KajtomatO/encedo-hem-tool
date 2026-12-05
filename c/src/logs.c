/*
 * logs.c — hem-tool `logs list` / `logs get` / `logs key`.
 *
 * implements: REQ-TOOL-012
 */
#include "logs.h"
#include "tool_auth.h"

#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#endif

#include "ehem/auth.h"
#include "ehem/logger.h"
#include "keys.h"    /* hem_tool_fprint_b64 + the shared report idiom */
#include "osrand.h"  /* the host challenge (REQ-TOOL-012) */

/* Print SDK failure detail (mirrors keys.c's report). */
static void lreport(FILE *err, ehem_ctx *ctx, ehem_rc rc, const char *what)
{
    hem_tool_report(err, ctx, rc, what);   /* REQ-TOOL-037: a 400 says so */
}

/* Two 8-hex file ids equal, either case. */
static bool same_id(const char *a, const char *b)
{
    for (; *a != '\0' && *b != '\0'; a++, b++) {
        char x = (*a >= 'A' && *a <= 'Z') ? (char)(*a - 'A' + 'a') : *a;
        char y = (*b >= 'A' && *b <= 'Z') ? (char)(*b - 'A' + 'a') : *b;
        if (x != y) {
            return false;
        }
    }
    return *a == '\0' && *b == '\0';
}

static int logs_login(ehem_ctx *ctx, const hem_logs_opts *o, FILE *err)
{
    ehem_rc rc;
    {
        int fw = hem_tool_firmware_gate(ctx, o->check_firmware, o->passphrase,
                                        o->mobile, err);
        if (fw != 0) {
            return fw;
        }
    }
    rc = hem_tool_login(ctx, o->passphrase, o->mobile, err);
    if (rc != EHEM_OK) {
        return hem_tool_login_exit(rc, HEM_LOGS_USAGE, HEM_LOGS_RUNTIME);
    }
    return HEM_LOGS_OK;
}

/* NOT_FOUND on the PPA-only routes usually means an EPA device. */
static int epa_or_runtime(FILE *err, ehem_ctx *ctx, ehem_rc rc,
                          const char *what)
{
    if (rc == EHEM_ERR_NOT_FOUND) {
        fprintf(err, "error: %s: not available on this device (EPA build "
                     "without a microSD, or nothing to fetch)\n", what);
    } else {
        lreport(err, ctx, rc, what);
    }
    return hem_tool_auth_exit(rc, err, HEM_LOGS_RUNTIME);
}

int hem_logs_list_run(ehem_ctx *ctx, const hem_logs_opts *o)
{
    FILE *out = (o->out != NULL) ? o->out : stdout;
    FILE *err = (o->err != NULL) ? o->err : stderr;
    size_t offset = 0;
    int64_t total = 0;
    size_t i;
    int ret;
    char current[9] = "";   /* the session's file: 8 hex (SDK-checked) */

    ret = logs_login(ctx, o, err);
    if (ret != HEM_LOGS_OK) {
        return ret;
    }

    do {
        ehem_logger_page *page = NULL;
        ehem_rc rc = ehem_logger_list(ctx, offset, 0, &page);   /* 0 = device default */
        if (rc != EHEM_OK) {
            return epa_or_runtime(err, ctx, rc, "logs list");
        }
        for (i = 0; i < page->count; i++) {
            fprintf(out, "%s\n", page->ids[i]);
        }
        if (current[0] == '\0' && page->current != NULL &&
            strlen(page->current) < sizeof current) {
            memcpy(current, page->current, strlen(page->current) + 1);
        }
        total = page->total;
        if (page->count == 0) {
            ehem_logger_page_free(page);
            break;                       /* defensive: no progress → stop */
        }
        offset += page->count;
        ehem_logger_page_free(page);
    } while ((int64_t)offset < total);

    fprintf(err, "total: %lld\n", (long long)total);
    if (current[0] != '\0') {
        /* Firmware 1.3.x never lists the session's own file (open for
         * writing; `logs get` on it answers 409) - name it on stderr so
         * stdout stays one downloadable id per line. */
        fprintf(err, "current session: %s (open - downloadable after the next "
                     "power-up)\n", current);
    }
    return HEM_LOGS_OK;
}

int hem_logs_get_run(ehem_ctx *ctx, const hem_logs_opts *o, const char *id,
                     const char *out_file)
{
    FILE *out = (o->out != NULL) ? o->out : stdout;
    FILE *err = (o->err != NULL) ? o->err : stderr;
    uint8_t *data = NULL;
    size_t len = 0;
    FILE *f;
    int ret;
    ehem_rc rc;

    if (id == NULL || id[0] == '\0') {
        fprintf(err, "error: logs get needs a log file id (see logs list)\n");
        return HEM_LOGS_USAGE;
    }
    /* The SDK's rule (exactly 8 hex digits), checked here too so a bad id
     * sends nothing - not even the firmware check (REQ-TOOL-012). */
    if (strlen(id) != 8 || strspn(id, "0123456789abcdefABCDEF") != 8) {
        fprintf(err, "error: a log file id is exactly 8 hex digits (see "
                     "logs list)\n");
        return HEM_LOGS_USAGE;
    }
    ret = logs_login(ctx, o, err);
    if (ret != HEM_LOGS_OK) {
        return ret;
    }

    rc = ehem_logger_get(ctx, id, &data, &len);
    if (hem_tool_rc_is_local_arg(ctx, rc)) {
        lreport(err, ctx, rc, "logs get");
        return HEM_LOGS_USAGE;
    }
    if (rc == EHEM_ERR_STATE) {
        /* Firmware 1.3.x answers 409 for the current session's log file
         * (open for writing; never listed, but its id can be asked for) -
         * and also, on the route or on the login before it, for a device
         * that is busy (software install, the disk format after an init) or
         * not initialised. Name the session's file only when the listing
         * confirms that `id` IS the current one. */
        ehem_logger_page *page = NULL;
        int current = 0;

        lreport(err, ctx, rc, "logs get");
        if (ehem_logger_list(ctx, 0, 1, &page) == EHEM_OK &&
            page->current != NULL && same_id(page->current, id)) {
            current = 1;
        }
        ehem_logger_page_free(page);
        if (current) {
            /* implements: REQ-TOOL-032 - a state refusal, exit 16. */
            fprintf(err, "the log file of the current session is still open "
                         "- download it after the next power-up\n");
            return hem_tool_state_refusal(err, "the log file is in use by "
                                               "the current session");
        }
        return hem_tool_auth_exit(rc, err, HEM_LOGS_RUNTIME);
    }
    if (rc == EHEM_ERR_NOT_FOUND) {
        /* 404: no such file (or an open failure), or an EPA build. */
        fprintf(err, "error: logs get: no log file %s on the device (see "
                     "`hem-tool logs list`; an EPA build without a microSD "
                     "has none)\n", id);
        return hem_tool_auth_exit(rc, err, HEM_LOGS_RUNTIME);
    }
    if (rc != EHEM_OK) {
        return epa_or_runtime(err, ctx, rc, "logs get");
    }

    if (out_file != NULL) {
        f = fopen(out_file, "wb");
        if (f == NULL) {
            fprintf(err, "error: cannot open '%s' for writing\n", out_file);
            ehem_logger_file_free(data);
            return HEM_LOGS_RUNTIME;
        }
    } else {
        f = out;
#ifdef _WIN32
        _setmode(_fileno(f), _O_BINARY);   /* bytes verbatim, as sign --raw */
#endif
    }
    if (len > 0 && fwrite(data, 1, len, f) != len) {
        fprintf(err, "error: short write%s%s\n",
                out_file != NULL ? " to " : "",
                out_file != NULL ? out_file : "");
        if (out_file != NULL) {
            fclose(f);
        }
        ehem_logger_file_free(data);
        return HEM_LOGS_RUNTIME;
    }
    if (out_file != NULL) {
        fclose(f);
        fprintf(err, "wrote %lu bytes to %s\n", (unsigned long)len, out_file);
    }
    ehem_logger_file_free(data);
    return HEM_LOGS_OK;
}

static int hexval(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* --challenge HEX: 64..128 hex digits (32..EHEM_LOGGER_NONCE_MAX bytes).
 * Returns the byte count, 0 when malformed. */
static size_t parse_challenge(const char *hex, uint8_t *out)
{
    size_t n = strlen(hex), i;
    if (n % 2 != 0 || n < 64 || n > 2 * EHEM_LOGGER_NONCE_MAX) {
        return 0;
    }
    for (i = 0; i < n / 2; i++) {
        int hi = hexval(hex[2 * i]), lo = hexval(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) {
            return 0;
        }
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return n / 2;
}

int hem_logs_key_run(ehem_ctx *ctx, const hem_logs_opts *o)
{
    FILE *out = (o->out != NULL) ? o->out : stdout;
    FILE *err = (o->err != NULL) ? o->err : stderr;
    ehem_logger_key_info *info = NULL;
    uint8_t chal[EHEM_LOGGER_NONCE_MAX];
    size_t chal_len = 32;
    int ret;
    ehem_rc rc, vrc;

    /* implements: REQ-TOOL-012 - the challenge is the verifier's: the host's
     * random bytes (never the device's own nonce, which is replayable), or
     * the value an auditor chose. Not a secret. */
    if (o->challenge_hex != NULL) {
        chal_len = parse_challenge(o->challenge_hex, chal);
        if (chal_len == 0) {
            fprintf(err, "error: --challenge must be 64..128 hex digits "
                         "(32..%d bytes)\n", EHEM_LOGGER_NONCE_MAX);
            return HEM_LOGS_USAGE;
        }
    } else if (hem_tool_os_random(chal, chal_len) != 0) {
        fprintf(err, "error: the host random generator failed\n");
        return HEM_LOGS_RUNTIME;
    }

    ret = logs_login(ctx, o, err);
    if (ret != HEM_LOGS_OK) {
        return ret;
    }
    rc = ehem_logger_key_challenge(ctx, chal, chal_len, &info);
    if (rc != EHEM_OK) {
        /* logs key works on both builds: a 404 is a plain failure here. */
        lreport(err, ctx, rc, "logs key");
        return hem_tool_fail_exit(ctx, rc, err, HEM_LOGS_USAGE,
                                  HEM_LOGS_RUNTIME);
    }
    vrc = ehem_logger_key_verify(ctx, info);

    fprintf(out, "key:          ");
    hem_tool_fprint_b64(out, info->key, EHEM_LOGGER_KEY_SIZE);
    fprintf(out, "\nnonce:        ");
    hem_tool_fprint_b64(out, info->nonce, info->nonce_len);
    fprintf(out, "\nnonce_signed: ");
    hem_tool_fprint_b64(out, info->nonce_signed, EHEM_LOGGER_SIG_SIZE);
    fprintf(out, "\n");
    if (vrc != EHEM_OK) {
        fprintf(out, "proof: INVALID\n");
        fprintf(err, "error: the device's signature over \"%s\" + the "
                     "challenge does not verify with this key (%s)\n",
                EHEM_LOGGER_KEY_PROOF_LABEL, ehem_rc_str(vrc));
        ehem_logger_key_free(info);
        return (vrc == EHEM_ERR_VERIFY_FAILED) ? HEM_LOGS_PROOF
                                               : HEM_LOGS_RUNTIME;
    }
    fprintf(out, "proof: valid (fresh challenge, %lu bytes)\n",
            (unsigned long)info->nonce_len);
    fprintf(err, "the proof shows the device holds the private half of this "
                 "log key now - not that the key belongs to a genuine Encedo "
                 "device (that is attestation)\n");

    ehem_logger_key_free(info);
    return HEM_LOGS_OK;
}
