/*
 * test_restart_wait.c — the restart wait shared by `reboot --wait`,
 * `wipe-device --wait` and `init-device --reboot` (restart_wait.c), and the
 * firmware check at connect plus the SDK 2.0 error helpers (tool_auth.c),
 * offline.
 *
 * verifies: REQ-TOOL-022 (the --wait restart proof: a device seen down then
 *           answering is back; one answering with an uptime LOWER than the
 *           one read before the request is back with no down gap [the
 *           virtual HEM]; an answer with an uptime not below it is the old
 *           instance - keep waiting; without the uptime before only the
 *           down-then-back shape counts; the attempts and the deadline end
 *           the wait with EHEM_ERR_UNREACHABLE; an uptime before below
 *           10 s is first settled - bounded, 15 probes - so the new boot's
 *           first answer can still be lower)
 * supports: REQ-TOOL-014 (`reboot --wait` uses the same wait; its own
 *           verification stays live, by convention)
 * verifies: REQ-TOOL-031 (the firmware check at connect: firmware 1.2.x →
 *           exit 15 with ONE message naming the 1.3.0 minimum and hem-tool
 *           1.3.0, after exactly one unauthenticated GET
 *           /api/system/version; an unreadable version → exit 15 "cannot
 *           read"; 1.3.0 / 1.3.1 / -DIAG / -sim / 1.4.0 → 0; a transport
 *           failure or a 500 → 0, left to the command; `status` reports
 *           first, then refuses a 1.2.x device with exit 15 - ONE version
 *           request in every case),
 *           REQ-TOOL-053 (the health lines: health OK / FAULT with the bit
 *           names, cc mode, disk format, audit log, key storage, key store,
 *           time, firmware upgrade, trusted time - each with its meaning,
 *           exit 0; the firmware line with the parsed version),
 *           REQ-TOOL-032 (EHEM_ERR_STATE → exit 16 with the line pointing at
 *           `hem-tool status`; a 503 status reply → 16),
 *           REQ-TOOL-037 (the SDK 2.0 EHEM_ERR_ARG split - only http_status
 *           0 is a local usage refusal; a failed login is usage only for
 *           its own ARG)
 * supports: REQ-TOOL-001 (the status report)
 */
#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <cmocka.h>

#include "ehem/ehem.h"
#include "ehem/keymgmt.h"
#include "ehem/system.h"
#include "restart_wait.h"
#include "status_cmd.h"
#include "tool_auth.h"
#include "transport.h"
#include "fake_transport.h"

/* --- a scripted probe ------------------------------------------------------ */

/* Each step: answered (with `uptime`) or down. */
typedef struct {
    int     up;
    int64_t uptime;
} step;

typedef struct {
    const step *steps;
    size_t      n;
    size_t      calls;
} script;

static ehem_rc scripted_probe(void *arg, ehem_status_info **out)
{
    script *s = (script *)arg;
    size_t i = s->calls++;

    *out = NULL;
    if (i >= s->n || !s->steps[i].up) {
        return EHEM_ERR_UNREACHABLE;
    }
    *out = calloc(1, sizeof **out);
    assert_non_null(*out);
    (*out)->uptime = s->steps[i].uptime;
    return EHEM_OK;
}

static void free_status(ehem_status_info *st)
{
    free(st);   /* allocated by scripted_probe: a bare struct, no strings */
}

static hem_restart_wait_opts opts_for(script *s, int64_t uptime_before,
                                      unsigned attempts)
{
    hem_restart_wait_opts o;
    memset(&o, 0, sizeof o);
    o.probe = scripted_probe;
    o.probe_arg = s;
    o.uptime_before = uptime_before;
    o.attempts = attempts;
    o.delay_ms = 0;
    o.deadline = 0;
    return o;
}

/* A physical device: the old instance answers (uptime not lower), then it
 * is down, then back → OK with the answering status. */
static void test_down_then_back(void **state)
{
    (void)state;
    static const step steps[] = { { 1, 502 }, { 0, 0 }, { 0, 0 }, { 1, 3 } };
    script s = { steps, 4, 0 };
    hem_restart_wait_opts o = opts_for(&s, 500, 10);
    ehem_status_info *back = NULL;

    assert_int_equal(hem_wait_restart(&o, &back), EHEM_OK);
    assert_non_null(back);
    assert_int_equal((int)back->uptime, 3);
    assert_int_equal((int)s.calls, 4);
    free_status(back);

    /* Back after a down gap even with a HIGHER uptime (a clock that kept
     * counting is not the old instance once it was seen down). */
    static const step steps2[] = { { 0, 0 }, { 1, 9000 } };
    script s2 = { steps2, 2, 0 };
    o = opts_for(&s2, 500, 10);
    assert_int_equal(hem_wait_restart(&o, NULL), EHEM_OK);
    assert_int_equal((int)s2.calls, 2);
}

/* The virtual HEM: no down gap - the first answer already has a lower
 * uptime → OK after one probe. Equal is not lower: keep waiting. */
static void test_lower_uptime(void **state)
{
    (void)state;
    static const step steps[] = { { 1, 2 } };
    script s = { steps, 1, 0 };
    hem_restart_wait_opts o = opts_for(&s, 500, 10);
    ehem_status_info *back = NULL;

    assert_int_equal(hem_wait_restart(&o, &back), EHEM_OK);
    assert_int_equal((int)back->uptime, 2);
    assert_int_equal((int)s.calls, 1);
    free_status(back);

    static const step steps2[] = { { 1, 500 }, { 1, 501 }, { 1, 0 } };
    script s2 = { steps2, 3, 0 };
    o = opts_for(&s2, 500, 10);
    assert_int_equal(hem_wait_restart(&o, NULL), EHEM_OK);
    assert_int_equal((int)s2.calls, 3);
}

/* Without the uptime before (< 0): an immediate answer may be the old
 * instance - only down-then-back counts. */
static void test_uptime_unknown(void **state)
{
    (void)state;
    static const step steps[] = { { 1, 1 }, { 1, 1 }, { 0, 0 }, { 1, 2 } };
    script s = { steps, 4, 0 };
    hem_restart_wait_opts o = opts_for(&s, -1, 10);

    assert_int_equal(hem_wait_restart(&o, NULL), EHEM_OK);
    assert_int_equal((int)s.calls, 4);
}

/* Attempts exhausted (old instance only, or down only) → UNREACHABLE with
 * exactly `attempts` probes; a deadline already past stops after one. */
static void test_timeout_and_deadline(void **state)
{
    (void)state;
    static const step old[] = { { 1, 600 }, { 1, 601 }, { 1, 602 } };
    script s = { old, 3, 0 };
    hem_restart_wait_opts o = opts_for(&s, 500, 3);
    ehem_status_info *back = (ehem_status_info *)0x1;

    assert_int_equal(hem_wait_restart(&o, &back), EHEM_ERR_UNREACHABLE);
    assert_null(back);
    assert_int_equal((int)s.calls, 3);

    script d = { NULL, 0, 0 };                 /* always down */
    o = opts_for(&d, 500, 5);
    assert_int_equal(hem_wait_restart(&o, NULL), EHEM_ERR_UNREACHABLE);
    assert_int_equal((int)d.calls, 5);

    script p = { NULL, 0, 0 };
    o = opts_for(&p, 500, 100);
    o.deadline = 1;                            /* 1970: already past */
    assert_int_equal(hem_wait_restart(&o, NULL), EHEM_ERR_UNREACHABLE);
    assert_int_equal((int)p.calls, 1);

    /* No probe / no opts → ARG. */
    assert_int_equal(hem_wait_restart(NULL, NULL), EHEM_ERR_ARG);
    o.probe = NULL;
    assert_int_equal(hem_wait_restart(&o, NULL), EHEM_ERR_ARG);
}

/* A device that restarted moments ago: the new boot answers its first
 * probe (>= 1 probe interval after the request) with uptime 1-2, never
 * below an uptime before of 0 or 1 - with no down gap the wait would run
 * out. hem_restart_settle first lets the uptime reach 10 s. */
static void test_settle_low_uptime(void **state)
{
    (void)state;
    int64_t up;

    /* Without settling: before 1, the new boot answers 1, 2, 3 → never
     * lower, no down gap → UNREACHABLE (the defect the settle prevents). */
    {
        static const step steps[] = { { 1, 1 }, { 1, 2 }, { 1, 3 } };
        script s = { steps, 3, 0 };
        hem_restart_wait_opts o = opts_for(&s, 1, 3);
        assert_int_equal(hem_wait_restart(&o, NULL), EHEM_ERR_UNREACHABLE);
    }
    /* Before 0: settle probes 3, 7, 10 → stops at 10 (3 probes); then the
     * new boot's 1 is lower → OK after one probe. */
    {
        static const step settle[] = { { 1, 3 }, { 1, 7 }, { 1, 10 },
                                       { 1, 99 } };
        static const step after[] = { { 1, 1 } };
        script s = { settle, 4, 0 };
        script a = { after, 1, 0 };
        hem_restart_wait_opts o;
        up = 0;
        assert_int_equal((int)hem_restart_settle(scripted_probe, &s, 0, &up), 3);
        assert_int_equal((int)up, 10);
        o = opts_for(&a, up, 3);
        assert_int_equal(hem_wait_restart(&o, NULL), EHEM_OK);
        assert_int_equal((int)a.calls, 1);
    }
    /* Before 1, the new boot answers 2. */
    {
        static const step settle[] = { { 1, 12 } };
        static const step after[] = { { 1, 2 } };
        script s = { settle, 1, 0 };
        script a = { after, 1, 0 };
        hem_restart_wait_opts o;
        up = 1;
        assert_int_equal((int)hem_restart_settle(scripted_probe, &s, 0, &up), 1);
        assert_int_equal((int)up, 12);
        o = opts_for(&a, up, 3);
        assert_int_equal(hem_wait_restart(&o, NULL), EHEM_OK);
    }
    /* Already >= 10, or unknown (-1): no probe at all. */
    {
        script s = { NULL, 0, 0 };
        up = 10;
        assert_int_equal((int)hem_restart_settle(scripted_probe, &s, 0, &up), 0);
        up = -1;
        assert_int_equal((int)hem_restart_settle(scripted_probe, &s, 0, &up), 0);
        assert_int_equal((int)up, -1);
        assert_int_equal((int)s.calls, 0);
    }
    /* A failed probe ends the settling, keeping the last uptime read. */
    {
        static const step steps[] = { { 1, 4 }, { 0, 0 }, { 1, 50 } };
        script s = { steps, 3, 0 };
        up = 2;
        assert_int_equal((int)hem_restart_settle(scripted_probe, &s, 0, &up), 2);
        assert_int_equal((int)up, 4);
    }
    /* Bounded: an uptime that never reaches 10 → HEM_RESTART_SETTLE_PROBES
     * probes, then the caller goes on. */
    {
        step steps[HEM_RESTART_SETTLE_PROBES + 2];
        script s;
        size_t i;
        for (i = 0; i < sizeof steps / sizeof steps[0]; i++) {
            steps[i].up = 1;
            steps[i].uptime = 5;
        }
        s.steps = steps;
        s.n = sizeof steps / sizeof steps[0];
        s.calls = 0;
        up = 5;
        assert_int_equal((int)hem_restart_settle(scripted_probe, &s, 0, &up),
                         HEM_RESTART_SETTLE_PROBES);
        assert_int_equal((int)up, 5);
    }
}

/* The context probe drives a real ehem_system_status over the fake
 * transport: the virtual-HEM shape end to end. */
static void test_ctx_probe(void **state)
{
    (void)state;
    ehem_transport *fake = fake_transport_new();
    ehem_options opts;
    ehem_ctx *ctx = NULL;
    hem_restart_wait_opts o;
    ehem_status_info *back = NULL;

    assert_non_null(fake);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"ctx\":0,\"uptime\":700,\"temp\":31,\"fls_state\":0,\"cc_mode\":0}"), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"ctx\":0,\"uptime\":1,\"temp\":31,\"fls_state\":0,\"cc_mode\":0}"), 0);
    ehem_options_init(&opts);
    opts.transport = fake;
    assert_int_equal(ehem_ctx_create("http://hem.local", &opts, &ctx), EHEM_OK);

    memset(&o, 0, sizeof o);
    o.probe = hem_status_probe_ctx;
    o.probe_arg = ctx;
    o.uptime_before = 500;
    o.attempts = 4;
    assert_int_equal(hem_wait_restart(&o, &back), EHEM_OK);
    assert_int_equal((int)back->uptime, 1);
    assert_int_equal((int)fake_transport_request_count(fake), 2);
    assert_string_equal(fake_transport_request(fake, 0)->path,
                        "/api/system/status");
    ehem_system_status_free(back);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* --- the firmware check at connect ------------------------------------------ */

static size_t slurp(FILE *f, char *buf, size_t cap)
{
    size_t n;
    rewind(f);
    n = fread(buf, 1, cap - 1, f);
    buf[n] = '\0';
    return n;
}

/* Run hem_tool_check_firmware against one scripted version reply (`rc` !=
 * EHEM_OK: a transport failure). Returns its exit; err captured. */
static int check_fw(ehem_rc rc, long status, const char *body, char *err_buf,
                    size_t cap, size_t *requests)
{
    ehem_transport *fake = fake_transport_new();
    ehem_options opts;
    ehem_ctx *ctx = NULL;
    FILE *err = tmpfile();
    int ret;

    assert_non_null(fake);
    assert_non_null(err);
    assert_int_equal(fake_transport_push_response(fake, rc, status, body), 0);
    ehem_options_init(&opts);
    opts.transport = fake;
    opts.no_auto_checkin = 1;
    assert_int_equal(ehem_ctx_create("https://hem.local", &opts, &ctx), EHEM_OK);
    ret = hem_tool_check_firmware(ctx, err);
    slurp(err, err_buf, cap);
    *requests = fake_transport_request_count(fake);
    if (*requests > 0) {
        const fake_captured_request *r0 = fake_transport_request(fake, 0);
        size_t h;
        assert_string_equal(r0->path, "/api/system/version");
        assert_int_equal(r0->method, EHEM_HTTP_GET);
        for (h = 0; h < r0->header_count; h++) {   /* unauthenticated */
            assert_true(strcmp(r0->headers[h].name, "Authorization") != 0);
        }
    }
    fclose(err);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
    return ret;
}

static void test_firmware_check(void **state)
{
    (void)state;
    char err[1024];
    size_t n = 0;

    /* Firmware 1.3.1 and a simulator build → 0, silent, one request. */
    assert_int_equal(check_fw(EHEM_OK, 200,
        "{\"hwv\":\"PPA rev 2.2\",\"fwv\":\"Encedo nGINE FW v1.3.1\","
        "\"blv\":\"Encedo nGINE BL v1.1.0\"}", err, sizeof err, &n), 0);
    assert_string_equal(err, "");
    assert_int_equal((int)n, 1);
    assert_int_equal(check_fw(EHEM_OK, 200,
        "{\"hwv\":\"PPA rev 2.2\",\"fwv\":\"Encedo nGINE FW v1.3.1-sim\"}",
        err, sizeof err, &n), 0);

    /* Firmware 1.2.2 → exit 15 (HEM_TOOL_EXIT_FIRMWARE), one message naming
     * the 1.3.0 minimum and hem-tool 1.3.0, after one request. */
    assert_int_equal(HEM_TOOL_EXIT_FIRMWARE, 15);
    assert_int_equal(check_fw(EHEM_OK, 200,
        "{\"hwv\":\"PPA rev 2.2\",\"fwv\":\"Encedo nGINE FW v1.2.2\","
        "\"blv\":\"Encedo nGINE BL v1.1.0\"}", err, sizeof err, &n),
        HEM_TOOL_EXIT_FIRMWARE);
    assert_non_null(strstr(err, "error: the device firmware is not supported "
                                "by this hem-tool"));
    assert_non_null(strstr(err, "v1.2.2"));
    assert_non_null(strstr(err, "needs device firmware 1.3.0 or newer"));
    assert_int_equal((int)n, 1);
    assert_non_null(strstr(err, "use hem-tool 1.3.0"));
    {
        const char *first = strstr(err, "error:");
        assert_null(strstr(first + 1, "error:"));   /* ONE message */
    }

    /* A fwv without a version token → exit 15, "cannot read". */
    assert_int_equal(check_fw(EHEM_OK, 200,
        "{\"hwv\":\"PPA rev 2.2\",\"fwv\":\"Encedo nGINE FW\"}",
        err, sizeof err, &n), HEM_TOOL_EXIT_FIRMWARE);
    assert_non_null(strstr(err, "cannot read the device firmware version"));

    /* A transport failure → 0: the command's own first request reports it
     * with the command's exit code. */
    assert_int_equal(check_fw(EHEM_ERR_UNREACHABLE, 0, NULL, err, sizeof err,
                              &n), 0);
    assert_string_equal(err, "");
    /* A device status (500) → 0 as well. */
    assert_int_equal(check_fw(EHEM_OK, 500, NULL, err, sizeof err, &n), 0);
    assert_string_equal(err, "");

    /* The other supported shapes (the SDK's test_check_firmware_supported):
     * 1.3.0, a -DIAG build, a newer 1.4.0 pass; 1.2.2-DIAG and 0.9.9 do not. */
    {
        static const char *const ok_fw[] = {
            "Encedo nGINE FW v1.3.0", "Encedo nGINE FW v1.3.1-DIAG",
            "Encedo nGINE FW v1.4.0" };
        static const char *const old_fw[] = {
            "Encedo nGINE FW v1.2.2-DIAG", "Encedo nGINE FW v0.9.9" };
        char body[160];
        size_t k;
        for (k = 0; k < sizeof ok_fw / sizeof ok_fw[0]; k++) {
            snprintf(body, sizeof body,
                     "{\"hwv\":\"PPA rev 2.2\",\"fwv\":\"%s\"}", ok_fw[k]);
            assert_int_equal(check_fw(EHEM_OK, 200, body, err, sizeof err, &n), 0);
            assert_string_equal(err, "");
        }
        for (k = 0; k < sizeof old_fw / sizeof old_fw[0]; k++) {
            snprintf(body, sizeof body,
                     "{\"hwv\":\"PPA rev 2.2\",\"fwv\":\"%s\"}", old_fw[k]);
            assert_int_equal(check_fw(EHEM_OK, 200, body, err, sizeof err, &n),
                             HEM_TOOL_EXIT_FIRMWARE);
            assert_int_equal((int)n, 1);
        }
    }

    /* No context → 0 with no I/O. */
    assert_int_equal(hem_tool_check_firmware(NULL, NULL), 0);
}

/* --- `status` (status_cmd.c) ----------------------------------------------- */

/* Run hem_status_run against a scripted status reply and version replies
 * (`v2` != NULL: the re-read after a refusal). Returns its exit; out/err
 * captured; *requests = the requests sent. */
static int run_status(ehem_rc st_rc, long st_http, const char *st_body,
                      const char *v1,
                      const char *v2, char *out_buf, char *err_buf,
                      size_t cap, size_t *requests)
{
    ehem_transport *fake = fake_transport_new();
    ehem_options opts;
    ehem_ctx *ctx = NULL;
    FILE *out = tmpfile();
    FILE *err = tmpfile();
    int ret;

    assert_non_null(fake);
    assert_non_null(out);
    assert_non_null(err);
    assert_int_equal(fake_transport_push_response(fake, st_rc, st_http,
                                                  st_body), 0);
    if (v1 != NULL) {
        assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, v1), 0);
    }
    if (v2 != NULL) {
        assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, v2), 0);
    }
    ehem_options_init(&opts);
    opts.transport = fake;
    opts.no_auto_checkin = 1;
    assert_int_equal(ehem_ctx_create("https://hem.local", &opts, &ctx), EHEM_OK);
    ret = hem_status_run(ctx, "https://hem.local", out, err);
    slurp(out, out_buf, cap);
    slurp(err, err_buf, cap);
    *requests = fake_transport_request_count(fake);
    fclose(out);
    fclose(err);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
    return ret;
}

static void test_status_report(void **state)
{
    (void)state;
    char out[2048];
    char err[2048];
    size_t n = 0;
    static const char V131[] =
        "{\"hwv\":\"PPA rev 2.2\",\"fwv\":\"Encedo nGINE FW v1.3.1\"}";
    static const char V122[] =
        "{\"hwv\":\"PPA rev 2.2\",\"fwv\":\"Encedo nGINE FW v1.2.2\","
        "\"blv\":\"Encedo nGINE BL v1.1.0\"}";

    /* Firmware 1.3.1, a PPA after its post-init format: the report names
     * `format: done` (the init messages point here), no fault lines, a
     * missing blv prints "-"; exit 0, two requests. */
    assert_int_equal(run_status(EHEM_OK, 200,
        "{\"ctx\":0,\"uptime\":42,\"temp\":31,\"fls_state\":0,"
        "\"cc_mode\":0,\"storage\":[\"8388607:rw\",\"0:-\"],"
        "\"format\":\"done\",\"https\":true}",
        V131, NULL, out, err, sizeof out, &n), 0);
    assert_int_equal((int)n, 2);
    assert_non_null(strstr(out, "Device: https://hem.local\n"));
    assert_non_null(strstr(out, "  uptime: 42 s\n"));
    assert_non_null(strstr(out, "  storage: 8388607:rw, 0:-\n"));
    /* verifies: REQ-TOOL-053 - the health lines (the healthy device) */
    assert_non_null(strstr(out, "  health: OK\n"));
    assert_non_null(strstr(out, "  cc mode: on (every runtime self-test "
                                "runs)\n"));
    assert_non_null(strstr(out, "  disk format: done\n"));
    assert_non_null(strstr(out, "  time: not set (hem-tool checkin "
                                "sets it)\n"));
    assert_non_null(strstr(out, "  firmware: Encedo nGINE FW v1.3.1 "
                                "(version 1.3.1)\n"));
    assert_non_null(strstr(out, "  bootloader: -\n"));
    assert_null(strstr(out, "LOCKED"));
    assert_null(strstr(out, "broken"));
    assert_null(strstr(out, "NOT BEING WRITTEN"));
    assert_string_equal(err, "");

    /* The 1.3.x fault fields (the SDK's STATUS_FAULTS reply of
     * test_system.c), one line each with its meaning; still exit 0. */
    assert_int_equal(run_status(EHEM_OK, 200,
        "{\"tts\":false,\"ctx\":7,\"uptime\":3,"
        "\"storage\":[\"0:-\",\"0:-\"],\"format\":\"done\",\"temp\":40,"
        "\"fls_state\":72,\"logger\":\"queue\",\"cc_mode\":3,"
        "\"fw_upgrade\":true,\"defrag\":\"service\",\"keystore\":\"broken\","
        "\"ts\":\"2026-12-05T10:00:00Z\"}",
        V131, NULL, out, err, sizeof out, &n), 0);
    assert_non_null(strstr(out, "  health: FAULT 0x48 (integrity, remote "
                                "lock) - most operations are refused; see "
                                "hem-tool selftest\n"));
    assert_non_null(strstr(out, "  cc mode: off, runtime tests disabled: "
                                "KAT, TRNG\n"));
    assert_non_null(strstr(out, "  audit log: NOT BEING WRITTEN (queue: "));
    assert_non_null(strstr(out, "  key storage: LOCKED - a reclaim could not "
                                "finish"));
    assert_non_null(strstr(out, "  key store: broken ranges"));
    assert_non_null(strstr(out, "  time: 2026-12-05T10:00:00Z UTC\n"));
    assert_non_null(strstr(out, "  firmware: upgraded since power-up - "
                                "reboot to run it\n"));
    assert_non_null(strstr(out, "  trusted time: off\n"));
    /* A format in progress; an uninitialised device prints no time line. */
    assert_int_equal(run_status(EHEM_OK, 200,
        "{\"ctx\":0,\"uptime\":42,\"temp\":31,\"fls_state\":0,"
        "\"format\":\"status3\",\"inited\":false}",
        "{\"hwv\":\"PPA rev 2.2\",\"fwv\":\"Encedo nGINE FW v1.3.1-sim\"}",
        NULL, out, err, sizeof out, &n), 0);
    assert_int_equal((int)n, 2);
    assert_non_null(strstr(out, "  disk format: status3 (in progress"));
    assert_non_null(strstr(out, "(version 1.3.1)"));
    assert_null(strstr(out, "  time:"));
    {
        const char *p;
        for (p = out; *p != '\0'; p++) {
            assert_true((unsigned char)*p < 0x80);   /* REQ-TOOL-029 */
        }
    }

    /* Firmware 1.2.2: the full report first, THEN the refusal with its
     * detail and exit 15; two requests (status, ONE version read - the
     * verdict is judged on it, no second GET /api/system/version). */
    assert_int_equal(run_status(EHEM_OK, 200,
        "{\"ctx\":0,\"uptime\":42,\"temp\":31,\"fls_state\":0}",
        V122, NULL, out, err, sizeof out, &n), HEM_TOOL_EXIT_FIRMWARE);
    assert_int_equal(HEM_TOOL_EXIT_FIRMWARE, 15);
    assert_int_equal((int)n, 2);
    assert_non_null(strstr(out, "  firmware: Encedo nGINE FW v1.2.2 "
                                "(version 1.2.2)\n"));
    assert_non_null(strstr(out, "  bootloader: Encedo nGINE BL v1.1.0\n"));
    assert_non_null(strstr(err, "error: the device firmware is not supported "
                                "by this hem-tool"));
    assert_non_null(strstr(err, "  detail: "));
    assert_non_null(strstr(err, "1.2.2"));
    assert_non_null(strstr(err, "use hem-tool 1.3.0"));

    /* No version token: reported, then exit 15 "cannot read". */
    assert_int_equal(run_status(EHEM_OK, 200,
        "{\"ctx\":0,\"uptime\":42,\"temp\":31,\"fls_state\":0}",
        "{\"hwv\":\"PPA rev 2.2\",\"fwv\":\"Encedo nGINE FW\"}", NULL,
        out, err, sizeof out, &n), HEM_TOOL_EXIT_FIRMWARE);
    assert_int_equal((int)n, 2);
    assert_non_null(strstr(out, "  firmware: Encedo nGINE FW\n"));
    assert_non_null(strstr(err, "cannot read the device firmware version"));

    /* A remote soft brick: status answers 503 → EHEM_ERR_STATE → exit 16
     * (the SDK's test_system.c test_status_503_soft_brick shape). */
    assert_int_equal(run_status(EHEM_OK, 503, NULL, NULL, NULL, out, err,
                                sizeof out, &n), 16);
    assert_int_equal((int)n, 1);
    assert_string_equal(out, "");
    assert_non_null(strstr(err, "EHEM_ERR_STATE"));
    assert_non_null(strstr(err, "hem-tool status"));

    /* The status read fails → exit 1, nothing on out, one request. */
    assert_int_equal(run_status(EHEM_ERR_UNREACHABLE, 0, NULL, NULL, NULL, out,
                                err, sizeof out, &n), 1);
    assert_int_equal((int)n, 1);
    assert_string_equal(out, "");
    assert_non_null(strstr(err, "error: system status: "));
}

/* SDK 2.0 maps a device 400 to EHEM_ERR_ARG with http_status 400: only an
 * ARG with http_status 0 (the SDK's own refusal before any I/O) is a usage
 * error. EHEM_ERR_STATE prints the state line and returns 16. */
static void test_error_helpers(void **state)
{
    (void)state;
    ehem_transport *fake = fake_transport_new();
    ehem_options opts;
    ehem_ctx *ctx = NULL;
    ehem_rc rc;
    FILE *err = tmpfile();
    char buf[1024];

    assert_non_null(fake);
    assert_non_null(err);
    ehem_options_init(&opts);
    opts.transport = fake;
    assert_int_equal(ehem_ctx_create("https://hem.local", &opts, &ctx), EHEM_OK);

    /* A local refusal: ehem_key_delete on a malformed kid, no I/O. */
    rc = ehem_key_delete(ctx, "not-a-kid");
    assert_int_equal(rc, EHEM_ERR_ARG);
    assert_true(hem_tool_rc_is_local_arg(ctx, rc));
    assert_int_equal((int)fake_transport_request_count(fake), 0);

    /* (A device 400 - ARG with http_status 400, not local - is driven
     * through the commands: test_keys_gen, test_sign_tool, test_tool_m7.) */
    assert_false(hem_tool_rc_is_local_arg(ctx, EHEM_ERR_STATE));
    assert_false(hem_tool_rc_is_local_arg(ctx, EHEM_OK));

    assert_int_equal(hem_tool_auth_exit(EHEM_ERR_STATE, err, 7), 16);
    assert_int_equal(HEM_TOOL_EXIT_STATE, 16);
    slurp(err, buf, sizeof buf);
    assert_non_null(strstr(buf, "current state"));
    assert_non_null(strstr(buf, "hem-tool status"));

    fclose(err);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_down_then_back),
        cmocka_unit_test(test_lower_uptime),
        cmocka_unit_test(test_uptime_unknown),
        cmocka_unit_test(test_timeout_and_deadline),
        cmocka_unit_test(test_settle_low_uptime),
        cmocka_unit_test(test_ctx_probe),
        cmocka_unit_test(test_firmware_check),
        cmocka_unit_test(test_status_report),
        cmocka_unit_test(test_error_helpers),
    };
    if (ehem_global_init() != EHEM_OK) {
        return 1;
    }
    int failed = cmocka_run_group_tests(tests, NULL, NULL);
    ehem_global_cleanup();
    return failed;
}
