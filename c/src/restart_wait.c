/*
 * restart_wait.c — wait for a device to come back after a restart (see
 * restart_wait.h).
 *
 * implements: REQ-TOOL-014, REQ-TOOL-022
 */
#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L   /* nanosleep under -std=c99 */
#endif
#include "restart_wait.h"

#ifdef _WIN32
#include <windows.h>
#endif

void hem_sleep_ms(unsigned ms)
{
    if (ms == 0) {
        return;
    }
#ifdef _WIN32
    Sleep(ms);
#else
    {
        struct timespec ts;
        ts.tv_sec  = (time_t)(ms / 1000u);
        ts.tv_nsec = (long)(ms % 1000u) * 1000000L;
        (void)nanosleep(&ts, NULL);
    }
#endif
}

ehem_rc hem_status_probe_ctx(void *ctx, ehem_status_info **out)
{
    return ehem_system_status((ehem_ctx *)ctx, out);
}

unsigned hem_restart_settle(hem_status_probe_fn probe, void *probe_arg,
                            unsigned delay_ms, int64_t *uptime)
{
    unsigned n = 0;

    if (probe == NULL || uptime == NULL) {
        return 0;
    }
    while (*uptime >= 0 && *uptime < HEM_RESTART_MIN_UPTIME &&
           n < HEM_RESTART_SETTLE_PROBES) {
        ehem_status_info *st = NULL;
        ehem_rc rc;

        hem_sleep_ms(delay_ms);
        rc = probe(probe_arg, &st);
        n++;
        if (rc != EHEM_OK || st == NULL) {
            ehem_system_status_free(st);
            break;
        }
        *uptime = st->uptime;
        ehem_system_status_free(st);
    }
    return n;
}

ehem_rc hem_wait_restart(const hem_restart_wait_opts *o,
                         ehem_status_info **back)
{
    unsigned i;
    int seen_down = 0;

    if (back != NULL) {
        *back = NULL;
    }
    if (o == NULL || o->probe == NULL) {
        return EHEM_ERR_ARG;
    }
    for (i = 0; i < o->attempts; i++) {
        ehem_status_info *st = NULL;

        hem_sleep_ms(o->delay_ms);
        if (o->probe(o->probe_arg, &st) != EHEM_OK || st == NULL) {
            seen_down = 1;
        } else if (seen_down ||
                   (o->uptime_before >= 0 && st->uptime < o->uptime_before)) {
            if (back != NULL) {
                *back = st;
            } else {
                ehem_system_status_free(st);
            }
            return EHEM_OK;
        } else {
            ehem_system_status_free(st);   /* the old instance, still up */
        }
        if (o->deadline != 0 && time(NULL) >= o->deadline) {
            break;
        }
    }
    return EHEM_ERR_UNREACHABLE;
}
