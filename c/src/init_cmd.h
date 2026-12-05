/*
 * init_cmd.h — hem-tool `init-device` (personalise an uninitialised device).
 *
 * implements: REQ-TOOL-021, REQ-TOOL-034 (the device policy set at
 *             initialisation: --policy LIST)
 *
 * hem-tool-core: the CLI and the unit tests drive one code path, using ONLY
 * the public SDK API. Live: the CI `live` job initialises its module with
 * the CLI, and the `disposable` wipe tests re-initialise it through this
 * code (tests/disposable/test_wipe_disposable.c, behind the SDK's
 * REQ-TEST-010 guard); on a physical module attended only.
 */
#ifndef HEM_TOOL_INIT_CMD_H
#define HEM_TOOL_INIT_CMD_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#include "ehem/ehem.h"

/* Exit codes (REQ-TOOL-021). */
enum {
    HEM_INIT_OK       = 0,  /* initialised */
    HEM_INIT_RUNTIME  = 1,  /* device / cloud / login failure */
    HEM_INIT_USAGE    = 2,  /* missing passphrase / master secret / cfg field */
    HEM_INIT_ALREADY  = 3,  /* device already initialised (firmware 1.3.x:
                             * 409 and a status without `inited`; 1.2.2
                             * answered 406, which now means a failed
                             * configuration write - HEM_INIT_RUNTIME) */
    HEM_INIT_RTC      = 4,  /* RTC still unset after the check-in (403) */
    HEM_INIT_CFG      = 5   /* cfg rejected by the device (400) */
};

/* The Manager's defaults (build.js:4189-4201, dev-device config). */
#define HEM_INIT_DEFAULT_IP           "192.168.7.1/24"
#define HEM_INIT_DEFAULT_STORAGE_MODE 81          /* 0x51, the first layout choice */
/* implements: REQ-TOOL-021 rev 6 (user decision 2026-12-05 second set (c)):
 * the default disk0 size in 512-byte SECTORS (the wire unit; 4 GiB). The SDK
 * cannot omit the value (ehem_init_params.storage_disk0size REQUIRED > 0, a
 * PPA requires the cfg field) and documents no default; 8388608 is the one
 * value the SDK itself personalises with (EHEM_DISPOSABLE_DISK0_SECTORS,
 * tests/disposable/disposable_init.h) and the value hem-tool 1.x sent. */
#define HEM_INIT_DEFAULT_DISK0_SIZE   8388608LL

/* Firmware 1.3.x cfg limits, checked before any request (REQ-TOOL-021): a
 * longer hostname would be cut silently by the device (a wrong TLS name). */
#define HEM_INIT_USER_MAX     63
#define HEM_INIT_EMAIL_MAX    63
#define HEM_INIT_HOSTNAME_MAX 55
#define HEM_INIT_ORIGIN_MAX   127

/* True when `mode` is one of the six storage modes firmware 1.3.x takes
 * (80, 81, 83, 160, 161, 163). */
bool hem_init_storage_mode_ok(long long mode);

/*
 * implements: REQ-TOOL-034 - the device policy set. `list` is "none" or one
 * or more of raw_ecdh_enabled, pubkey_in_search, pubkey_in_list joined by
 * commas (each at most once, case-sensitive, no blanks). Writes the
 * EHEM_POLICY_* bits to *out and returns 0; an unknown name, a repeat, an
 * empty element or "none" with a name prints one line naming the valid
 * names on `err` (NULL -> stderr) and returns HEM_INIT_USAGE.
 */
int hem_policy_parse(const char *list, unsigned *out, FILE *err);

/* The names of `bits` in the device's order joined by commas, or "none";
 * returns buf. */
const char *hem_policy_format(unsigned bits, char *buf, size_t cap);

/* --reboot poll defaults (~3 minutes total). */
#define HEM_INIT_POLL_ATTEMPTS 90u
#define HEM_INIT_POLL_DELAY_MS 2000u

typedef struct {
    const char *passphrase;     /* becomes the device's user password; NULL
                                 * -> asked twice on the terminal
                                 * (REQ-TOOL-067) when the prompt is on,
                                 * else a usage error */
    /* Exactly one master-secret source (--master-words / --master-secret-hex
     * were removed in 2.0.0, REQ-TOOL-021 rev 6): */
    const char *master_words;   /* EHEM_MASTER_WORDS (24 BIP39 words) */
    const char *master_hex;     /* EHEM_MASTER_SECRET_HEX (64 hex chars) */
    const char *master_file;    /* --master-file: one line, the 24 words or
                                 * the 64 hex digits (told apart by form) */
    int         master_generate;/* --master-generate: the SDK makes the 24 words, printed ONCE */
    /* cfg — required: */
    const char *user;
    const char *email;
    const char *hostname;
    /* cfg — optional (NULL/0 → the Manager's default): */
    const char *ip;             /* "A.B.C.D/prefix" → HEM_INIT_DEFAULT_IP */
    int         storage_mode;   /* → HEM_INIT_DEFAULT_STORAGE_MODE */
    bool        storage_mode_set; /* given: must be one of the six */
    int64_t     disk0_size;     /* SECTORS → HEM_INIT_DEFAULT_DISK0_SIZE */
    bool        disk0_set;      /* given: must be positive */
    const char *origin;         /* → "*" */
    int         dnsd;
    int         no_trusted_ts;
    int         no_trusted_backend;
    int         no_allow_keysearch;
    int         gen_csr;
    int         ctx_id;
    const char *policy_list;    /* --policy LIST (REQ-TOOL-034); NULL = none */
    /* output / follow-up: */
    const char *csr_out;        /* --csr-out FILE: write the PEM CSR here
                                 * instead of printing it */
    int         reboot;         /* --reboot: reboot when required and wait */
    /* Asked instead of `reboot` when the device reports reboot_required
     * (init-wizard, REQ-TOOL-028): nonzero = reboot now and wait. NULL (the
     * init-device case) = `reboot` decides. */
    int       (*confirm_reboot)(void *arg);
    void       *confirm_arg;
    unsigned    poll_attempts;  /* 0 → HEM_INIT_POLL_ATTEMPTS */
    unsigned    poll_delay_ms;  /* VERBATIM (0 = none) */
    FILE       *out;            /* report (NULL → stdout) */
    FILE       *err;            /* diagnostics (NULL → stderr) */
    bool        check_firmware; /* REQ-TOOL-031 after the local checks
                                 * (hem_tool_firmware_gate) */
} hem_init_opts;

/*
 * `hem-tool init-device ...` (REQ-TOOL-021):
 *   1. validate inputs (zero traffic on a usage error): the required
 *      fields, the firmware 1.3.x limits above, the six storage modes, a
 *      positive disk0 size, the policy names, one master source;
 *   2. resolve the master secret (words → ehem_master_secret_from_mnemonic;
 *      hex; a --master-file; or generate + print the words ONCE);
 *   3. check-in — the init endpoints demand a set RTC (warn-and-continue:
 *      a 403 from the init itself is reported as HEM_INIT_RTC);
 *   4. ehem_device_init with the policy set; print instanceid /
 *      reboot_required / the policy / the CSR as PEM; then wait for the
 *      post-init disk format (PPA: status `format` until "done" - the
 *      device refuses everything else meanwhile);
 *   5. with --reboot and reboot_required: reboot and poll until the device
 *      has restarted (seen down then back, or back with a lower uptime).
 */
int hem_init_device_run(ehem_ctx *ctx, const hem_init_opts *o);

#endif /* HEM_TOOL_INIT_CMD_H */
