/*
 * keys.h — hem-tool `keys` subcommands + the protected-key classifier.
 *
 * implements: REQ-TOOL-004 (`keys list` — read-only inventory with marking),
 *             REQ-TOOL-005 (the protected-key classifier: system records by
 *             type, pairings by descr, the legacy labels),
 *             REQ-TOOL-006 (`keys rm` — removal with the protected-key guard),
 *             REQ-TOOL-007 (`keys pub` — public material + typed metadata),
 *             REQ-TOOL-009 (`keys gen` — generate a key on the device),
 *             REQ-TOOL-011 (`keys update` — per-field label / descr change),
 *             REQ-TOOL-033 (one acquisition: keys rm / keys update sets),
 *             REQ-TOOL-036 (`keys list --pubkey`),
 *             REQ-TOOL-066 (`keys import` - an external public key)
 *
 * Lives in hem-tool-core (like cert_install.c) so the CLI and the unit tests
 * drive one code path, using ONLY the public SDK API. `keys list` (marking),
 * `keys rm` (guarding), `keys update` and `ext list` share
 * hem_key_is_protected() — the single source of the protected-key policy (no
 * duplicated rule constants anywhere else).
 */
#ifndef HEM_KEYS_H
#define HEM_KEYS_H

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>

#include "ehem/ehem.h"
#include "ehem/keymgmt.h"   /* ehem_key_family (hem_keys_gen_default_mode) */

/* Exit codes shared by the keys subcommands (REQ-TOOL-004). */
enum {
    HEM_KEYS_OK      = 0,  /* success */
    HEM_KEYS_RUNTIME = 1,  /* login / list failure (message printed) */
    HEM_KEYS_USAGE   = 2   /* missing passphrase / environment */
};

typedef struct {
    const char *passphrase;   /* login passphrase; NULL → HEM_KEYS_USAGE */
    bool        mobile;       /* --mobile: push-confirm auth (REQ-TOOL-018) */
    bool        pubkey;       /* --pubkey: each key's public key (REQ-TOOL-036) */
    FILE       *out;          /* listing output (NULL → stdout) */
    FILE       *err;          /* diagnostics (NULL → stderr) */
    bool        check_firmware; /* REQ-TOOL-031 after the local checks
                                 * (hem_tool_firmware_gate) */
} hem_keys_opts;

/* Small helpers shared across hem-tool-core subcommands (keys pub, sign):
 * kid validation (32 hex chars) and material/output encoders. */
bool hem_tool_kid_ok(const char *s);

/* The local label / descr checks of keys gen / keys update / otp derive
 * (REQ-TOOL-009 / 050; exit 2, nothing sent): a 1..64 printable-ASCII label,
 * a descr of at most 128 bytes not starting with the reserved pairing
 * prefix. NULL = not given. True when they pass; else one line on `err`. */
bool hem_key_fields_ok(const char *label, const char *descr, FILE *err);
void hem_tool_fprint_b64(FILE *f, const uint8_t *raw, size_t len);
void hem_tool_fprint_hex(FILE *f, const uint8_t *raw, size_t len);

/*
 * Protected-key classifier (REQ-TOOL-005 rev 3). True exactly when one holds:
 *   1. `type` marks a device system record: it carries the GENERIC_DER role,
 *      or classifies as the certificate / DER private-key family (firmware
 *      1.3.x: "PKEY,GENERIC_DER", "ATT,PKEY,GENERIC_DER" - the TLS and the
 *      attestation key - and "CERT,GENERIC_DER");
 *   2. the first 6 bytes of `descr` are the ASCII "EXTAID" (a paired
 *      authenticator's record, which unpairs the phone when deleted);
 *   3. `label` is exactly "TLS PrivateKey" / "TLS Certificate", or contains
 *      "(Android)" / "(iPhone)" case-insensitively (the wipe_keys.py rule).
 * Any argument may be NULL (that rule then does not apply).
 *
 * The ONE place the protected-key policy is spelled out — keys list
 * (marking), keys rm (guarding), keys update, ext list and the tests call it.
 */
bool hem_key_is_protected(const char *label, const char *type,
                          const uint8_t *descr, size_t descr_len);

/* The classifier on a listed entry (label, type, descr). */
bool hem_key_entry_is_protected(const ehem_key_entry *e);

/* Rule 3 alone: the label would classify the key as protected (keys update
 * warns when a rename gives a key such a label). */
bool hem_key_label_is_protected(const char *label);

/* Rule 1 alone: a read-only device system record (keys update withholds). */
bool hem_key_type_is_system(const char *type);

/* Rule 2 alone: a paired authenticator's record (descr "EXTAID" + pid). */
bool hem_key_descr_is_pairing(const uint8_t *descr, size_t descr_len);

/* The reserved descr prefix of the pairing records and its length (6): the
 * search pattern of `ext list` (REQ-TOOL-016), the same constant. */
extern const char HEM_KEY_PAIRING_PREFIX[];
#define HEM_KEY_PAIRING_PREFIX_LEN 6

/*
 * `hem-tool keys list [--pubkey]` (REQ-TOOL-004, REQ-TOOL-036): log in, walk
 * the whole repository (read-only), and print each key as "<kid>  '<label>'
 * (<type>)" with protected keys marked "[PROTECTED]", then a summary line
 * (total + protected counts). With o->pubkey the walk asks for the public
 * keys: each key the device returned one for gets a "      pubkey: <b64>"
 * line, the summary adds "K with a public key", and a note on o->err says
 * when keys that could carry one came without (the device policy
 * pubkey_in_list is off). Returns a HEM_KEYS_* code.
 */
int hem_keys_list_run(ehem_ctx *ctx, const hem_keys_opts *o);

/* Options for `keys rm` (REQ-TOOL-006). Selection is `all` XOR one-or-more
 * `prefixes` (neither / both → HEM_KEYS_USAGE). */
typedef struct {
    const char        *passphrase;   /* login passphrase; NULL → HEM_KEYS_USAGE */
    bool        mobile;       /* --mobile: push-confirm auth (REQ-TOOL-018) */
    int                all;          /* --all: every non-protected key */
    const char *const *prefixes;     /* --label-prefix values (label prefixes) */
    size_t             prefix_count;
    int                dry_run;      /* --dry-run: report, delete nothing */
    int                assume_yes;   /* --yes: skip the bulk prompt (never protected) */
    FILE              *out;          /* report + progress (NULL → stdout) */
    FILE              *err;          /* diagnostics (NULL → stderr) */
    FILE              *in;           /* confirmation input (NULL → stdin) */
    bool        check_firmware; /* REQ-TOOL-031 after the local checks
                                 * (hem_tool_firmware_gate) */
} hem_keys_rm_opts;

/* Output format for `keys pub` (REQ-TOOL-007). */
typedef enum {
    HEM_KEYS_PUB_B64 = 0,   /* human summary, material as padded base64 */
    HEM_KEYS_PUB_HEX,       /* human summary, material as lowercase hex */
    HEM_KEYS_PUB_RAW        /* material bytes ONLY on out (pipeline use) */
} hem_keys_pub_format;

typedef struct {
    const char         *passphrase;  /* login passphrase; NULL → HEM_KEYS_USAGE */
    bool        mobile;       /* --mobile: push-confirm auth (REQ-TOOL-018) */
    const char         *kid;         /* 32 hex chars; NULL/malformed → USAGE, no I/O */
    hem_keys_pub_format format;
    FILE               *out;         /* summary / raw material (NULL → stdout) */
    FILE               *err;         /* diagnostics (NULL → stderr) */
    bool        check_firmware; /* REQ-TOOL-031 after the local checks
                                 * (hem_tool_firmware_gate) */
} hem_keys_pub_opts;

/*
 * `hem-tool keys pub <kid>` (REQ-TOOL-007): log in, fetch the key via
 * ehem_key_get (read-only), and print a human summary — the device type
 * string, the REQ-KEY-006 classification (family, modes), the update
 * timestamp, and the public material (`pubkey` or `der`) as padded base64
 * (HEX: lowercase hex instead). RAW writes the raw material bytes ALONE to
 * o->out (prose only on o->err) so pipes stay clean. A symmetric key (no
 * material on the wire) prints its metadata plus an explicit note and still
 * returns HEM_KEYS_OK — the get succeeded. Key not found (device 406) is
 * HEM_KEYS_RUNTIME with a message naming the kid.
 */
int hem_keys_pub_run(ehem_ctx *ctx, const hem_keys_pub_opts *o);

/*
 * The mode `keys gen` sends for a NIST-P/K type when --mode is omitted
 * (REQ-TOOL-009): the device's own default, ECDH-only, cannot sign. The one
 * definition the command, its help text and `keys types` (REQ-TOOL-027) use.
 */
#define HEM_KEYS_GEN_NIST_MODE "ECDH,ExDSA"

/* The --mode `keys gen` sends for `family` when --mode is omitted:
 * HEM_KEYS_GEN_NIST_MODE for the four NIST-P/K families (REQ-KEY-006), NULL —
 * no mode field — for every other family. */
const char *hem_keys_gen_default_mode(ehem_key_family family);

/* The six --mode literals firmware 1.3.x knows (REQ-TOOL-009), matched
 * exactly; the one list keys gen checks and its help prints. */
const char *const *hem_keys_gen_modes(size_t *count);

/* Options for `keys gen` (REQ-TOOL-009). `type` and `label` are required. */
typedef struct {
    const char *passphrase;   /* login passphrase; NULL → HEM_KEYS_USAGE */
    bool        mobile;       /* --mobile: push-confirm auth (REQ-TOOL-018) */
    const char *type;         /* device type literal; NULL → USAGE */
    const char *label;        /* key label, 1..64 printable ASCII; NULL → USAGE */
    const char *descr;        /* optional descr — raw bytes are these string
                                 bytes (<= 128, not "EXTAID..."); NULL omits it */
    const char *mode;         /* one of the six literals; NULL → auto (the tool
                                 sends ECDH,ExDSA for NIST-P/K, else none) */
    FILE       *out;          /* the new kid (NULL → stdout) */
    FILE       *err;          /* diagnostics + the default-mode note (NULL → stderr) */
    bool        check_firmware; /* REQ-TOOL-031 after the local checks
                                 * (hem_tool_firmware_gate) */
} hem_keys_gen_opts;

/*
 * `hem-tool keys gen <TYPE>` (REQ-TOOL-009): log in and create a key via
 * ehem_key_create, printing the new 32-hex kid to o->out. `type` is passed
 * verbatim (no tool allowlist). When o->mode is NULL and TYPE classifies to a
 * NIST-P/K family (REQ-KEY-006), the tool sends mode "ECDH,ExDSA" and notes it
 * on o->err — firmware 1.3.x gives a NIST key created without a mode no
 * usage flag at all; for every other family an omitted mode sends no mode
 * field. A mode that is not one of the six exact literals, a label outside
 * 1..64 printable bytes, a descr over 128 bytes or starting "EXTAID" is
 * HEM_KEYS_USAGE with no I/O. A device 400/406/500 is HEM_KEYS_RUNTIME
 * (REQ-TOOL-037), its 409 the state exit 16 (storage full).
 */
int hem_keys_gen_run(ehem_ctx *ctx, const hem_keys_gen_opts *o);

/*
 * `hem-tool keys rm` (REQ-TOOL-006), with wipe_keys.py semantics: partition the
 * repository into regular targets, protected targets (a protected key is a
 * target only when some prefix equals its label EXACTLY), and protected keys
 * skipped as partial matches; print the partition; then (unless --dry-run)
 * delete regular targets behind ONE bulk prompt (--yes skips it) and each
 * protected target behind its own literal-"YES" prompt (--yes never applies).
 * Without --dry-run the list and the deletes share ONE acquisition of the
 * set "keymgmt:list keymgmt:del" (REQ-TOOL-033: one login / one push).
 * A failed delete is reported and processing continues. Returns HEM_KEYS_OK (0)
 * on success / dry-run / nothing-to-do, HEM_KEYS_RUNTIME (1) on a user abort or
 * any failed delete, HEM_KEYS_USAGE (2) on a selection/passphrase error.
 */
int hem_keys_rm_run(ehem_ctx *ctx, const hem_keys_rm_opts *o);

/* Options for `keys import` (REQ-TOOL-066). `type` and `label` are
 * required; the raw public key comes from `in_path` or `in`. */
typedef struct {
    const char *passphrase;   /* login passphrase; NULL -> the prompt / USAGE */
    bool        mobile;       /* --mobile: push-confirm auth (REQ-TOOL-018) */
    const char *type;         /* one of the 14 asymmetric type names, verbatim */
    const char *label;        /* 1..64 printable ASCII (the keys gen limits) */
    const char *descr;        /* optional descr (<= 128 bytes, not EXTAID...) */
    const char *mode;         /* ECDH | ExDSA | ECDH,ExDSA (verbatim); NULL
                                 omits it; HPKE / ECDH_RAW* refused (2) */
    const char *in_path;      /* --in FILE: the raw public key (NULL = in) */
    FILE       *out;          /* the new kid (NULL -> stdout) */
    FILE       *err;          /* diagnostics (NULL -> stderr) */
    FILE       *in;           /* the key's stream (NULL -> stdin) */
    bool        check_firmware; /* REQ-TOOL-031 after the local checks */
} hem_keys_import_opts;

/*
 * `hem-tool keys import TYPE --label LABEL [--in FILE] [--mode MODE] [--descr
 * STR]` (REQ-TOOL-066): store one external PUBLIC key (raw bytes, the form
 * `keys pub --raw` prints) with ehem_key_import under scope keymgmt:imp and
 * print the new KID. Local refusals (exit 2, nothing sent): no TYPE or
 * --label, an empty / unreadable input or one over 2592 bytes, a mode the
 * device refuses for every import (HPKE, ECDH_RAW, ECDH_RAW,ExDSA), a label /
 * descr outside the keys gen limits. The device's 409 (the same key already
 * stored, storage full / busy) is exit 16 with the same-key hint; its 400 /
 * 406 exit 1 (REQ-TOOL-037).
 */
int hem_keys_import_run(ehem_ctx *ctx, const hem_keys_import_opts *o);

/* Options for `keys update` (REQ-TOOL-011 rev 4): at least one of `label` /
 * `descr`; each field changes on its own. */
typedef struct {
    const char *passphrase;   /* login passphrase; NULL → HEM_KEYS_USAGE */
    bool        mobile;       /* --mobile: push-confirm auth (REQ-TOOL-018) */
    const char *kid;          /* 32 hex chars; NULL/malformed → USAGE, no I/O */
    const char *label;        /* new label (1..64 printable); NULL = keep */
    const char *descr;        /* new descr (these string bytes, <= 128, not
                                 "EXTAID..."); "" = remove; NULL = keep */
    int         assume_yes;   /* --yes; deliberately IGNORED for protected keys */
    FILE       *out;          /* progress (NULL → stdout) */
    FILE       *err;          /* diagnostics + warnings (NULL → stderr) */
    FILE       *in;           /* confirmation input (NULL → stdin) */
    bool        check_firmware; /* REQ-TOOL-031 after the local checks
                                 * (hem_tool_firmware_gate) */
} hem_keys_update_opts;

/*
 * `hem-tool keys update <kid> [--label L] [--descr D]` (REQ-TOOL-011): one
 * acquisition for the set "keymgmt:use:<kid> keymgmt:upd" (REQ-TOOL-033),
 * one ehem_key_get (its label, type and descr decide), one ehem_key_update
 * with only the given fields.
 *
 * Withheld, exit 16 (REQ-TOOL-032), no update sent: a GENERIC_DER system
 * record ("read-only system record"); a --descr (a removal included) on a
 * pairing record (descr "EXTAID..."). A protected key otherwise (in practice
 * renaming a paired phone) needs the interactive literal "YES" on o->in;
 * --yes is deliberately ignored; a refusal exits HEM_KEYS_OK with "skipped".
 * Renaming to a protected-looking label proceeds with a warning. Unknown kid
 * (404 on the get) → HEM_KEYS_RUNTIME naming it.
 */
int hem_keys_update_run(ehem_ctx *ctx, const hem_keys_update_opts *o);

#endif /* HEM_KEYS_H */
