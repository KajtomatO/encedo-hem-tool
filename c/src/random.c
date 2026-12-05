/*
 * random.c — hem-tool `random` subcommand: device random bytes (the
 * device DRBG, read without a key since SDK 2.0).
 *
 * implements: REQ-TOOL-010
 *
 * Public-API-only (include/ehem/), so the same code drives the real device
 * from main() and the fake transport from the unit test.
 */
#include "random.h"
#include "tool_auth.h"

#include <ctype.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#endif

#include "ehem/auth.h"
#include "ehem/crypto.h"

#include "keys.h"   /* hem_tool_fprint_hex, report style */
#include "secret_out.h"   /* hem_tool_wipe */

/* Print the last-error detail recorded on the context (mirrors sign.c). */
static void report(FILE *err, ehem_ctx *ctx, ehem_rc rc, const char *what)
{
    hem_tool_report(err, ctx, rc, what);   /* REQ-TOOL-037: a 400 says so */
}

/* Parse N: decimal digits only, 1..HEM_RANDOM_N_MAX. Returns 0 on failure. */
static long parse_count(const char *s)
{
    long v = 0;
    if (s == NULL || *s == '\0') {
        return 0;
    }
    for (; *s != '\0'; s++) {
        if (!isdigit((unsigned char)*s)) {
            return 0;
        }
        v = v * 10 + (*s - '0');
        if (v > HEM_RANDOM_N_MAX) {
            return -1;
        }
    }
    return v;
}

int hem_random_run(ehem_ctx *ctx, const hem_random_opts *o)
{
    FILE *out = (o->out != NULL) ? o->out : stdout;
    FILE *err = (o->err != NULL) ? o->err : stderr;
    static uint8_t buf[HEM_RANDOM_N_MAX];
    long n;
    ehem_rc rc;

    n = parse_count(o->count_arg);
    if (n <= 0) {
        fprintf(err, "error: 'random' needs a byte count N (1..%d)\n",
                HEM_RANDOM_N_MAX);
        return HEM_RANDOM_USAGE;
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
        return hem_tool_login_exit(rc, HEM_RANDOM_USAGE, HEM_RANDOM_RUNTIME);
    }

    /* GET /api/crypto/random/<n> (REQ-OPS-010): no key, any bearer - the
     * login above gives the SDK its one keymgmt:search token. */
    rc = ehem_random(ctx, buf, (size_t)n);
    if (rc != EHEM_OK) {
        report(err, ctx, rc, "random");
        return hem_tool_fail_exit(ctx, rc, err, HEM_RANDOM_USAGE,
                                  HEM_RANDOM_RUNTIME);
    }

    if (o->raw) {
#ifdef _WIN32
        _setmode(_fileno(out), _O_BINARY);
#endif
        fwrite(buf, 1, (size_t)n, out);
    } else {
        hem_tool_fprint_hex(out, buf, (size_t)n);
        fprintf(out, "\n");
    }
    hem_tool_wipe(buf, (size_t)n);   /* entropy handed over; keep no copy */

    return HEM_RANDOM_OK;
}
