/*
 * restart_wait.h — wait for a device to come back after a restart it was
 * asked for (`reboot --wait`, `wipe-device --wait`).
 *
 * implements: REQ-TOOL-014, REQ-TOOL-022
 *
 * A restart is proven by either of two shapes:
 *   - a probe that FAILED (the device was seen down) followed by one that
 *     answers - a physical device, which keeps serving ~2 s after accepting
 *     the request and is then gone for a while;
 *   - an answer whose uptime is LOWER than the one read before the request -
 *     the virtual HEM (hem-playground) swaps the new boot in inside the
 *     request, so there is no down gap at all (the SDK's KNOWN-ISSUES
 *     "Reboots take time"; its test_reboot_live waits the same way).
 * An answer with an uptime not below the one read before is the old instance
 * still serving: keep waiting.
 *
 * hem-tool-core, public SDK API only; the probe is a callback so the CLI can
 * open a fresh short-timeout context per probe while the unit tests drive a
 * fake-transport context.
 */
#ifndef HEM_TOOL_RESTART_WAIT_H
#define HEM_TOOL_RESTART_WAIT_H

#include <stdint.h>
#include <time.h>

#include "ehem/system.h"

/* One status probe: return EHEM_OK and the status in *out (the caller frees
 * it with ehem_system_status_free), or any other rc when the device did not
 * answer. */
typedef ehem_rc (*hem_status_probe_fn)(void *arg, ehem_status_info **out);

typedef struct {
    hem_status_probe_fn probe;
    void               *probe_arg;
    int64_t             uptime_before; /* the uptime read before the restart
                                        * request; < 0 = unknown (only the
                                        * down-then-back shape counts) */
    unsigned            attempts;      /* probes at most (>= 1) */
    unsigned            delay_ms;      /* sleep before each probe, VERBATIM
                                        * (0 = none: the probe paces itself) */
    time_t              deadline;      /* stop at this wall-clock time
                                        * (0 = no time bound) */
} hem_restart_wait_opts;

/*
 * Probe until the device is back (either shape above). Returns EHEM_OK with
 * the answering status in *back (caller frees; `back` may be NULL), or
 * EHEM_ERR_UNREACHABLE when the attempts / the deadline ran out.
 */
ehem_rc hem_wait_restart(const hem_restart_wait_opts *o,
                         ehem_status_info **back);

/*
 * The lower-uptime shape needs room: the new boot answers the first probe
 * at least one probe interval after the request, i.e. already with an
 * uptime of a second or more, which must still be BELOW the uptime read
 * before. A device that restarted moments ago is given those seconds first
 * (the SDK's test_reboot_live does the same: MIN_UPTIME_BEFORE 10,
 * SETTLE_PROBES 15).
 */
#define HEM_RESTART_MIN_UPTIME  10   /* s the uptime before must reach */
#define HEM_RESTART_SETTLE_PROBES 15 /* status probes at most to get there */

/*
 * When 0 <= *uptime < HEM_RESTART_MIN_UPTIME, probe (sleeping `delay_ms`
 * before each, verbatim) until an answer reports at least
 * HEM_RESTART_MIN_UPTIME, at most HEM_RESTART_SETTLE_PROBES times; *uptime
 * gets the last uptime read. A failed probe ends the settling (the
 * down-then-back shape still counts). Returns the probes sent. An unknown
 * uptime (< 0) or one already high enough sends nothing.
 */
unsigned hem_restart_settle(hem_status_probe_fn probe, void *probe_arg,
                            unsigned delay_ms, int64_t *uptime);

/* The probe over an existing context: ehem_system_status(arg). */
ehem_rc hem_status_probe_ctx(void *ctx, ehem_status_info **out);

/* Sleep `ms` milliseconds (0 = return at once). */
void hem_sleep_ms(unsigned ms);

#endif /* HEM_TOOL_RESTART_WAIT_H */
