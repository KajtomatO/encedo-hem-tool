/*
 * init_cmd.c — hem-tool `init-device` (see init_cmd.h).
 *
 * implements: REQ-TOOL-021, REQ-TOOL-032 (409 on the init: 3 when the
 *             status shows the device initialised, else 16; the reboot
 *             withheld while the disks format: 16), REQ-TOOL-034 (--policy)
 */
#include "init_cmd.h"

#include <ctype.h>
#include <string.h>

#include "ehem/auth.h"
#include "ehem/system.h"
#include "restart_wait.h"
#include "secret_out.h"   /* hem_tool_wipe (REQ-TOOL-038) */
#include "tool_auth.h"

/* After an init a PPA formats its disks in the background and answers 409
 * (EHEM_ERR_STATE) everywhere but status and version until status `format`
 * reads "done" (SDK 2.0 API guide, "The calls right after
 * ehem_device_init()"); a build that does not format sends no `format`.
 * Poll status until then. Returns true when done; *uptime gets the last
 * uptime read (-1 when no probe answered). */
static bool wait_format(ehem_ctx *ctx, unsigned attempts, unsigned delay_ms,
                        FILE *out, int64_t *uptime)
{
    unsigned i;
    int told = 0;

    *uptime = -1;
    for (i = 0; i < attempts; i++) {
        ehem_status_info *st = NULL;
        if (i > 0) {
            hem_sleep_ms(delay_ms);
        }
        if (ehem_system_status(ctx, &st) != EHEM_OK) {
            continue;
        }
        *uptime = st->uptime;
        if (st->format == NULL || strcmp(st->format, "done") == 0) {
            if (told) {
                fprintf(out, "disk format done\n");
            }
            ehem_system_status_free(st);
            return true;
        }
        if (!told) {
            fprintf(out, "the device formats its disks (%s); waiting for it "
                         "to finish...\n", st->format);
            told = 1;
        }
        ehem_system_status_free(st);
    }
    return false;
}

static void ireport(FILE *err, ehem_ctx *ctx, ehem_rc rc, const char *what)
{
    const ehem_error *e = ehem_last_error(ctx);
    fprintf(err, "error: %s: %s", what, ehem_rc_str(rc));
    if (e->http_status != 0) {
        fprintf(err, " (HTTP %ld)", e->http_status);
    }
    if (e->message[0] != '\0') {
        fprintf(err, " - %s", e->message);
    }
    fputc('\n', err);
    hem_tool_note_rejection(err, ctx);   /* REQ-TOOL-037 */
}

static int hexval(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* 64 hex characters → 32 bytes. */
static bool parse_hex32(const char *hex, uint8_t out[EHEM_MASTER_SECRET_SIZE])
{
    size_t i;
    if (hex == NULL || strlen(hex) != 2 * EHEM_MASTER_SECRET_SIZE) {
        return false;
    }
    for (i = 0; i < EHEM_MASTER_SECRET_SIZE; i++) {
        int hi = hexval(hex[2 * i]), lo = hexval(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) {
            return false;
        }
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return true;
}

/* The device's policy names in bit order (REQ-TOOL-034): the names
 * hem-tool config reports back, verbatim. */
static const struct {
    const char *name;
    unsigned    bit;
} POLICIES[] = {
    { "raw_ecdh_enabled", EHEM_POLICY_RAW_ECDH_ENABLED },
    { "pubkey_in_search", EHEM_POLICY_PUBKEY_IN_SEARCH },
    { "pubkey_in_list",   EHEM_POLICY_PUBKEY_IN_LIST },
};
#define POLICY_COUNT (sizeof POLICIES / sizeof POLICIES[0])

int hem_policy_parse(const char *list, unsigned *out, FILE *err_in)
{
    FILE *err = (err_in != NULL) ? err_in : stderr;
    unsigned bits = 0;
    const char *p = list;

    *out = 0;
    if (list != NULL && strcmp(list, "none") == 0) {
        return 0;
    }
    if (list == NULL || list[0] == '\0') {
        goto bad;
    }
    for (;;) {
        size_t len = strcspn(p, ",");
        size_t i;
        unsigned bit = 0;
        for (i = 0; i < POLICY_COUNT; i++) {
            if (strlen(POLICIES[i].name) == len &&
                strncmp(POLICIES[i].name, p, len) == 0) {
                bit = POLICIES[i].bit;
            }
        }
        if (bit == 0 || (bits & bit) != 0) {
            goto bad;           /* unknown, empty, "none" in a list, repeat */
        }
        bits |= bit;
        if (p[len] == '\0') {
            break;
        }
        p += len + 1;
    }
    *out = bits;
    return 0;
bad:
    fprintf(err, "error: --policy must be none or a comma list (no blanks, "
                 "each once) of raw_ecdh_enabled, pubkey_in_search, "
                 "pubkey_in_list (got '%s')\n", list != NULL ? list : "");
    return HEM_INIT_USAGE;
}

const char *hem_policy_format(unsigned bits, char *buf, size_t cap)
{
    size_t i, used = 0;
    if (cap == 0) {
        return buf;
    }
    buf[0] = '\0';
    for (i = 0; i < POLICY_COUNT; i++) {
        if (bits & POLICIES[i].bit) {
            int n = snprintf(buf + used, cap - used, "%s%s",
                             used > 0 ? "," : "", POLICIES[i].name);
            if (n < 0 || (size_t)n >= cap - used) {
                break;
            }
            used += (size_t)n;
        }
    }
    if (used == 0) {
        snprintf(buf, cap, "none");
    }
    return buf;
}

/* One status storage entry "<digits>:<state>": the disk's last sector + 1
 * into *sectors. False for any other form (no digits, no ':', more than 15
 * digits - far beyond any card, and no overflow below). */
static bool disk_sectors(const char *e, int64_t *sectors)
{
    int64_t last = 0;
    size_t n = 0;

    if (e == NULL) {
        return false;
    }
    while (e[n] >= '0' && e[n] <= '9') {
        if (n == 15) {
            return false;
        }
        last = last * 10 + (e[n] - '0');
        n++;
    }
    if (n == 0 || e[n] != ':') {
        return false;
    }
    *sectors = last + 1;
    return true;
}

/* implements: REQ-TOOL-021 rev 7 / REQ-TOOL-028 rev 9 - Encedo Manager's
 * disk0 default (app/views/personalise.js start(): disk0Gb =
 * max(1, min(totalGb - 1, round(totalGb / 4) || 1)); app/session.js
 * sectorsToGb = floor(sectors / 2097152), gbToSectors = gb * 2097152).
 * Unlike the Manager's form, which offers 1 GiB when the card size is
 * unknown or under 2 GiB, hem-tool sends its own 4 GiB fallback there (see
 * init_cmd.h). */
int64_t hem_init_default_disk0(const ehem_status_info *st, hem_disk0_why *why,
                               int64_t *card_gib)
{
    int64_t total = 0, gib = 0, q;
    bool usable = st != NULL && st->storage_count > 0;
    size_t i;

    for (i = 0; usable && i < st->storage_count; i++) {
        int64_t n = 0;
        usable = disk_sectors(st->storage[i], &n) &&
                 total <= INT64_MAX / 4 - n;
        total += usable ? n : 0;
    }
    if (usable) {
        gib = total / HEM_INIT_SECTORS_PER_GIB;
    }
    if (gib < 2) {
        if (why != NULL) {
            *why = HEM_DISK0_UNKNOWN;
        }
        if (card_gib != NULL) {
            *card_gib = 0;
        }
        return HEM_INIT_DEFAULT_DISK0_SIZE;
    }
    q = (gib + 2) / 4;            /* Math.round(gib / 4), x.5 up */
    if (q < 1) {
        q = 1;
    }
    if (q > gib - 1) {
        q = gib - 1;
    }
    if (why != NULL) {
        *why = HEM_DISK0_QUARTER;
    }
    if (card_gib != NULL) {
        *card_gib = gib;
    }
    return q * HEM_INIT_SECTORS_PER_GIB;
}

bool hem_init_storage_mode_ok(long long mode)
{
    return mode == 80 || mode == 81 || mode == 83 || mode == 160 ||
           mode == 161 || mode == 163;
}

/* --master-file: one line - the 24 words or 64 hex digits. Reads at most
 * cap - 1 bytes; strips the trailing newline and blanks. Returns 0, or -1
 * when the file cannot be read or holds more than one line's worth. */
static int read_master_file(const char *path, char *buf, size_t cap)
{
    FILE *f = fopen(path, "rb");
    size_t n, start = 0;
    if (f == NULL) {
        return -1;
    }
    n = fread(buf, 1, cap - 1, f);
    if (n == cap - 1 && fgetc(f) != EOF) {
        fclose(f);
        hem_tool_wipe(buf, cap);
        return -1;
    }
    fclose(f);
    buf[n] = '\0';
    while (n > 0 && isspace((unsigned char)buf[n - 1])) {
        buf[--n] = '\0';
    }
    while (buf[start] != '\0' && isspace((unsigned char)buf[start])) {
        start++;
    }
    if (start > 0) {
        memmove(buf, buf + start, n - start + 1);
    }
    return 0;
}

/* The base64 CSR the device returned (DER PKCS#10) as a PEM block: the
 * base64 text re-folded to 64 columns, whitespace the device put in
 * dropped (no decode needed). */
static int write_csr_pem(FILE *f, const char *b64)
{
    size_t col = 0;
    const char *p;
    if (fputs("-----BEGIN CERTIFICATE REQUEST-----\n", f) == EOF) {
        return -1;
    }
    for (p = b64; *p != '\0'; p++) {
        if (isspace((unsigned char)*p)) {
            continue;
        }
        fputc(*p, f);
        if (++col == 64) {
            fputc('\n', f);
            col = 0;
        }
    }
    if (col > 0) {
        fputc('\n', f);
    }
    return fputs("-----END CERTIFICATE REQUEST-----\n", f) == EOF ? -1 : 0;
}

static bool too_long(const char *s, size_t max)
{
    return s != NULL && strlen(s) > max;
}

/* implements: REQ-TOOL-021 rev 6 / REQ-TOOL-067 - the passphrase becomes the
 * device's user password: from EHEM_PASSPHRASE, or asked twice (hidden) on
 * the terminal and compared. 0, or HEM_INIT_USAGE with nothing sent. */
static int init_passphrase(const char **pw, FILE *err)
{
    if (hem_tool_ask_passphrase(pw, false, true, false, err) != 0) {
        return HEM_INIT_USAGE;
    }
    if (*pw == NULL || (*pw)[0] == '\0') {
        fprintf(err, "error: no passphrase - set EHEM_PASSPHRASE (it becomes "
                     "the device's user password)\n");
        return HEM_INIT_USAGE;
    }
    return 0;
}

int hem_init_device_run(ehem_ctx *ctx, const hem_init_opts *o)
{
    FILE *out = (o->out != NULL) ? o->out : stdout;
    FILE *err = (o->err != NULL) ? o->err : stderr;
    unsigned attempts = (o->poll_attempts != 0) ? o->poll_attempts
                                                : HEM_INIT_POLL_ATTEMPTS;
    uint8_t secret[EHEM_MASTER_SECRET_SIZE];
    char *generated = NULL;
    char filebuf[1024];
    char polbuf[64];
    char d0note[96];
    int64_t disk0 = 0;
    unsigned policy = 0;
    ehem_init_params p;
    ehem_init_info *info = NULL;
    ehem_rc rc;
    int sources;
    int ret = HEM_INIT_OK;
    int do_reboot = o->reboot;
    int format_done = 1;
    int64_t uptime = -1;
    const char *pw = o->passphrase;   /* EHEM_PASSPHRASE, or the prompt */

    /* 1. Inputs — zero traffic on a usage error. The passphrase comes last
     *    (init_passphrase, just before the firmware check): a usage error
     *    never costs a typed passphrase (REQ-TOOL-067). */
    sources = (o->master_words != NULL && o->master_words[0] != '\0') +
              (o->master_hex != NULL && o->master_hex[0] != '\0') +
              (o->master_file != NULL && o->master_file[0] != '\0') +
              (o->master_generate != 0);
    if (sources != 1) {
        fprintf(err, "error: give exactly one master-secret source: "
                     "EHEM_MASTER_WORDS (24 words), EHEM_MASTER_SECRET_HEX "
                     "(64 hex digits), --master-file FILE or "
                     "--master-generate\n");
        return HEM_INIT_USAGE;
    }
    if (o->user == NULL || o->user[0] == '\0' || o->email == NULL ||
        o->email[0] == '\0' || o->hostname == NULL || o->hostname[0] == '\0') {
        fprintf(err, "error: --user, --email and --hostname are required\n");
        return HEM_INIT_USAGE;
    }
    /* implements: REQ-TOOL-021 - the firmware 1.3.x limits, before any
     * request (the device would cut a longer value silently or refuse). */
    if (too_long(o->user, HEM_INIT_USER_MAX) ||
        too_long(o->email, HEM_INIT_EMAIL_MAX) ||
        too_long(o->hostname, HEM_INIT_HOSTNAME_MAX) ||
        too_long(o->origin, HEM_INIT_ORIGIN_MAX)) {
        fprintf(err, "error: too long - --user and --email take at most %d "
                     "bytes, --hostname %d, --origin %d\n",
                HEM_INIT_USER_MAX, HEM_INIT_HOSTNAME_MAX, HEM_INIT_ORIGIN_MAX);
        return HEM_INIT_USAGE;
    }
    if ((o->storage_mode_set || o->storage_mode != 0) &&
        !hem_init_storage_mode_ok(o->storage_mode)) {
        fprintf(err, "error: --storage-mode must be one of 80, 81, 83, 160, "
                     "161, 163 (got %d)\n", o->storage_mode);
        return HEM_INIT_USAGE;
    }
    if ((o->disk0_set && o->disk0_size <= 0) || o->disk0_size < 0) {
        fprintf(err, "error: --disk0-size must be a positive number of "
                     "512-byte sectors\n");
        return HEM_INIT_USAGE;
    }
    if (o->policy_list != NULL &&
        hem_policy_parse(o->policy_list, &policy, err) != 0) {
        return HEM_INIT_USAGE;
    }
    hem_policy_format(policy, polbuf, sizeof polbuf);

    /* 2. The master secret. No context is given to the conversions: their
     * detail could quote a mistyped word back. A generated mnemonic is
     * printed only for a device this hem-tool supports, so the firmware
     * check comes first on that path; on the others it follows the local
     * parse (REQ-TOOL-031, nothing sent on a usage error). */
    if (o->master_generate) {
        ret = init_passphrase(&pw, err);
        if (ret == 0) {
            ret = hem_tool_firmware_gate(ctx, o->check_firmware, pw, false,
                                         err);
        }
        if (ret != 0) {
            return ret;
        }
        rc = ehem_mnemonic_generate(ctx, &generated);
        if (rc != EHEM_OK) {
            ireport(err, ctx, rc, "master-generate");
            return HEM_INIT_RUNTIME;
        }
        rc = ehem_master_secret_from_mnemonic(NULL, generated, secret);
        if (rc != EHEM_OK) {
            fprintf(err, "error: master-generate: %s\n", ehem_rc_str(rc));
            hem_tool_wipe(secret, sizeof secret);
            hem_tool_wipe(generated, strlen(generated));
            ehem_mnemonic_free(generated);
            return HEM_INIT_RUNTIME;
        }
        fprintf(out,
                "==================== MASTER MNEMONIC - KEEP THESE 24 WORDS ====================\n"
                "%s\n"
                "===============================================================================\n"
                "They are the device's master persona (Encedo Manager's master passphrase).\n"
                "They are printed ONCE and never stored; the master key can never be rotated.\n",
                generated);
        hem_tool_wipe(generated, strlen(generated));
        ehem_mnemonic_free(generated);
        generated = NULL;
    } else {
        const char *words = NULL, *hex = NULL;
        if (o->master_file != NULL && o->master_file[0] != '\0') {
            if (read_master_file(o->master_file, filebuf, sizeof filebuf) != 0) {
                fprintf(err, "error: cannot read --master-file '%s' (one "
                             "line: the 24 words or 64 hex digits)\n",
                        o->master_file);
                return HEM_INIT_USAGE;
            }
            /* Told apart by form: 64 hex digits, else the words. */
            if (parse_hex32(filebuf, secret)) {
                hex = filebuf;
            } else {
                words = filebuf;
            }
        } else if (o->master_words != NULL && o->master_words[0] != '\0') {
            words = o->master_words;
        } else {
            hex = o->master_hex;
        }
        if (words != NULL) {
            rc = ehem_master_secret_from_mnemonic(NULL, words, secret);
            if (rc != EHEM_OK) {
                hem_tool_wipe(filebuf, sizeof filebuf);
                hem_tool_wipe(secret, sizeof secret);
                fprintf(err, "error: the master words are not a valid "
                             "24-word BIP39 mnemonic (English words, "
                             "checksum)\n");
                return HEM_INIT_USAGE;
            }
        } else if (!parse_hex32(hex, secret)) {
            hem_tool_wipe(filebuf, sizeof filebuf);
            hem_tool_wipe(secret, sizeof secret);
            fprintf(err, "error: the master secret hex must be exactly 64 hex "
                         "characters (32 bytes)\n");
            return HEM_INIT_USAGE;
        }
        hem_tool_wipe(filebuf, sizeof filebuf);
        ret = init_passphrase(&pw, err);
        if (ret == 0) {
            ret = hem_tool_firmware_gate(ctx, o->check_firmware, pw, false,
                                         err);
        }
        if (ret != 0) {
            hem_tool_wipe(secret, sizeof secret);
            return ret;
        }
    }

    /* 3. implements: REQ-TOOL-021 rev 7 - without --disk0-size, Encedo
     *    Manager's default from one status read (the card size; an
     *    unreadable status counts as an unknown size). The SDK cannot leave
     *    the value out (ehem_init_params.storage_disk0size REQUIRED > 0). */
    if (o->disk0_size != 0) {
        disk0 = o->disk0_size;
        d0note[0] = '\0';
    } else {
        ehem_status_info *st = NULL;
        hem_disk0_why why;
        int64_t gib = 0;
        (void)ehem_system_status(ctx, &st);   /* failed: st stays NULL */
        disk0 = hem_init_default_disk0(st, &why, &gib);
        ehem_system_status_free(st);
        if (why == HEM_DISK0_QUARTER) {
            snprintf(d0note, sizeof d0note, " (a quarter of the %lld GiB "
                     "card, Encedo Manager's default)", (long long)gib);
        } else {
            snprintf(d0note, sizeof d0note, " (4 GiB, hem-tool's fallback: "
                     "card size unknown or under 2 GiB)");
        }
    }

    /*    Then the check-in: the init endpoints demand a set RTC (best
     *    effort - a 403 from the init itself is the authoritative
     *    verdict). */
    {
        ehem_checkin_info *ci = NULL;
        fprintf(out, "check-in: setting the device clock...\n");
        rc = ehem_system_checkin(ctx, &ci);
        ehem_checkin_result_free(ci);
        if (rc != EHEM_OK) {
            fprintf(err, "warning: check-in failed (%s) - continuing, the RTC "
                         "may already be set\n", ehem_rc_str(rc));
        }
    }

    /* 4. The init (REQ-AUTH-011). */
    ehem_init_params_init(&p);
    p.passphrase         = pw;
    p.master_secret      = secret;
    p.user               = o->user;
    p.email              = o->email;
    p.hostname           = o->hostname;
    p.ip                 = (o->ip != NULL && o->ip[0] != '\0') ? o->ip : HEM_INIT_DEFAULT_IP;
    p.storage_mode       = o->storage_mode != 0 ? o->storage_mode : HEM_INIT_DEFAULT_STORAGE_MODE;
    p.storage_disk0size  = disk0;
    p.origin             = o->origin;              /* NULL → "*" in the SDK */
    p.dnsd               = o->dnsd;
    p.no_trusted_ts      = o->no_trusted_ts;
    p.no_trusted_backend = o->no_trusted_backend;
    p.no_allow_keysearch = o->no_allow_keysearch;
    p.gen_csr            = o->gen_csr;
    p.ctx_id             = o->ctx_id;
    p.policy             = policy;

    /* implements: REQ-TOOL-021 rev 7 - a run without --disk0-size says
     * where its value came from (a quarter of the card, or hem-tool's
     * fallback);
     * a given size is printed plain. */
    fprintf(out, "initialising %s (user '%s', ip %s, storage_mode %d, "
                 "disk0 %lld sectors%s, policy %s)...\n",
            o->hostname, o->user, p.ip, p.storage_mode,
            (long long)p.storage_disk0size, d0note, polbuf);
    rc = ehem_device_init(ctx, &p, &info);
    hem_tool_wipe(secret, sizeof secret);
    if (rc != EHEM_OK) {
        long st = ehem_last_error(ctx)->http_status;
        ireport(err, ctx, rc, "init");
        if (rc == EHEM_ERR_STATE) {
            /* Firmware 1.3.x answers "already initialised" with 409 - and
             * also "busy" and a self-test failure state. The status tells
             * them apart: an initialised device omits `inited`. */
            ehem_status_info *s2 = NULL;
            int already = 0;
            if (ehem_system_status(ctx, &s2) == EHEM_OK) {
                /* status sends `inited` only while it is false */
                already = !s2->has_inited || s2->inited;
            }
            ehem_system_status_free(s2);
            if (already) {
                fprintf(err, "the device is already initialised\n");
                return HEM_INIT_ALREADY;
            }
            /* implements: REQ-TOOL-032 - any other 409 here (busy, an FLS
             * state, the status read failing) is the state exit 16. */
            return hem_tool_state_refusal(err, "the device is busy or in a "
                                               "self-test failure state");
        }
        if (hem_tool_rc_is_local_arg(ctx, rc)) {
            /* REQ-TOOL-037: refused by the SDK before anything was sent. */
            return HEM_INIT_USAGE;
        }
        if (st == 406) {
            /* Firmware 1.3.x: writing the configuration failed and the
             * device stays uninitialised (1.2.2's 406 meant "already
             * initialised"). Never wipe on this one. */
            fprintf(err, "the device could not store the configuration and "
                         "stays uninitialised - run init-device again\n");
            return HEM_INIT_RUNTIME;
        }
        if (st == 500) {
            fprintf(err, "it may already be initialised - check hem-tool "
                         "status before retrying\n");
            return HEM_INIT_RUNTIME;
        }
        if (st == 403) {
            return HEM_INIT_RTC;
        }
        if (st == 400) {
            return HEM_INIT_CFG;
        }
        return HEM_INIT_RUNTIME;
    }

    fprintf(out, "initialised: instanceid=%s reboot_required=%s%s\n",
            info->instanceid, info->reboot_required ? "yes" : "no",
            info->genuine != NULL ? " (attestation token received)" : "");
    fprintf(out, "policy: %s\n", polbuf);
    if (policy & EHEM_POLICY_RAW_ECDH_ENABLED) {
        /* implements: REQ-TOOL-034 - the one weakening policy, said once. */
        fprintf(err, "warning: raw_ecdh_enabled is set - every ECDH key of "
                     "this device now returns its raw shared secret (weaker "
                     "key isolation); only a wipe changes it\n");
    }
    if (info->csr != NULL) {
        /* The device returns base64 DER PKCS#10; hem-tool writes PEM. */
        if (o->csr_out != NULL && o->csr_out[0] != '\0') {
            FILE *f = fopen(o->csr_out, "wb");
            if (f == NULL || write_csr_pem(f, info->csr) != 0) {
                fprintf(err, "error: cannot write the CSR to '%s'\n", o->csr_out);
                if (f != NULL) {
                    fclose(f);
                }
                ret = HEM_INIT_RUNTIME;
            } else {
                fclose(f);
                fprintf(out, "csr: written to %s (PEM)\n", o->csr_out);
            }
        } else {
            fprintf(out, "csr:\n");
            (void)write_csr_pem(out, info->csr);
        }
    }

    /* The post-init disk format (PPA) must end before the device takes any
     * other request - the reboot below and the login of the "next" step. */
    if (!wait_format(ctx, attempts, o->poll_delay_ms, out, &uptime)) {
        if (do_reboot && info->reboot_required && o->confirm_reboot == NULL) {
            fprintf(err, "error: the disk format did not finish within the "
                         "wait - check `hem-tool status` (format: done), then "
                         "run `hem-tool reboot`\n");
            ehem_init_info_free(info);
            /* REQ-TOOL-032: the reboot is withheld - the device would refuse
             * it (409) while it formats. */
            return hem_tool_state_refusal(err, "the disks are still being "
                                               "formatted");
        }
        fprintf(err, "warning: the disk format has not finished yet - the "
                     "device refuses other requests until `hem-tool status` "
                     "shows format: done\n");
        format_done = 0;
    }
    if (info->reboot_required && o->confirm_reboot != NULL) {
        /* The wizard: no question whose "yes" would be refused while the
         * format runs - the next-steps line says to reboot later. */
        do_reboot = format_done ? (o->confirm_reboot(o->confirm_arg) != 0) : 0;
    }
    /* implements: REQ-TOOL-021 rev 5 - firmware 1.3.x loads its TLS
     * material only from the key storage, which the init has just emptied:
     * the device answers over http:// until tls-recover restores HTTPS. */
    fprintf(out, "next: %srestore HTTPS with `hem-tool --url http://<host> "
                 "tls-recover`, then log in with the passphrase\n",
            info->reboot_required && !do_reboot
                ? "hem-tool reboot (required), then " : "");

    /* 5. Optional reboot + wait (the cached system:config bearer is used). */
    if (do_reboot && info->reboot_required) {
        hem_restart_wait_opts wo;
        if (!format_done) {
            fprintf(err, "error: not rebooting while the disk format runs - "
                         "run `hem-tool reboot` once `hem-tool status` shows "
                         "format: done\n");
            ehem_init_info_free(info);
            return hem_tool_state_refusal(err, "the disks are still being "
                                               "formatted");
        }
        /* A device that restarted moments ago (an init right after a
         * wipe) gets a few seconds first, so the new boot's uptime can
         * still be lower (restart_wait.h). */
        (void)hem_restart_settle(hem_status_probe_ctx, ctx, o->poll_delay_ms,
                                 &uptime);
        rc = ehem_system_reboot(ctx);
        if (rc != EHEM_OK) {
            ireport(err, ctx, rc, "reboot");
            ehem_init_info_free(info);
            return hem_tool_auth_exit(rc, err, HEM_INIT_RUNTIME);
        }
        fprintf(out, "rebooting; waiting for the device to answer again...\n");
        /* Down and back, or back with a lower uptime (restart_wait.h). */
        wo.probe         = hem_status_probe_ctx;
        wo.probe_arg     = ctx;
        wo.uptime_before = uptime;
        wo.attempts      = attempts;
        wo.delay_ms      = o->poll_delay_ms;
        wo.deadline      = 0;
        if (hem_wait_restart(&wo, NULL) == EHEM_OK) {
            fprintf(out, "device back\n");
            ehem_init_info_free(info);
            return ret;
        }
        fprintf(err, "error: the device did not answer again within the wait "
                     "- check it and run `hem-tool status`\n");
        ehem_init_info_free(info);
        return HEM_INIT_RUNTIME;
    }
    ehem_init_info_free(info);
    return ret;
}
