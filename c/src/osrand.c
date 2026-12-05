/*
 * osrand.c — the host operating system's random generator (see osrand.h).
 *
 * implements: REQ-TOOL-012
 */
#if !defined(_WIN32) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE 1   /* getrandom() under -std=c99 */
#endif
#include "osrand.h"

#include <string.h>

#ifdef _WIN32
#  include <windows.h>
#  include <bcrypt.h>
#elif defined(__linux__)
#  include <errno.h>
#  include <sys/random.h>
#else
#  include <stdio.h>
#endif

#include "secret_out.h"   /* hem_tool_wipe */

static hem_tool_os_random_fn g_hook;

void hem_tool_os_random_set_hook(hem_tool_os_random_fn fn)
{
    g_hook = fn;
}

static int os_fill(uint8_t *buf, size_t n)
{
#ifdef _WIN32
    if (n > 0xffffffffu) {
        return -1;
    }
    return BCryptGenRandom(NULL, buf, (ULONG)n,
                           BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0 ? 0 : -1;
#elif defined(__linux__)
    size_t got = 0;
    while (got < n) {
        ssize_t r = getrandom(buf + got, n - got, 0);
        if (r < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        got += (size_t)r;
    }
    return 0;
#else
    FILE *f = fopen("/dev/urandom", "rb");
    size_t got;
    if (f == NULL) {
        return -1;
    }
    got = fread(buf, 1, n, f);
    fclose(f);
    return got == n ? 0 : -1;
#endif
}

int hem_tool_os_random(uint8_t *buf, size_t n)
{
    int rc;
    if (buf == NULL) {
        return -1;
    }
    rc = (g_hook != NULL) ? g_hook(buf, n) : os_fill(buf, n);
    if (rc != 0) {
        hem_tool_wipe(buf, n);
    }
    return rc;
}
