---
id: REQ-TOOL-032
title: Exit 16 - the device is busy or in a state that forbids the operation
status: draft
priority: must
revision: 1   # 2026-12-05: drafted for hem-tool 2.0 (SDK 2.0.0-rc1); critique pass the same day: language-neutral statement, the withheld-request case (init-device format wait, defrag start), the broader 16 text, the ext pair / init text changes moved to REQ-TOOL-016 / 021, the live criterion split
source: user decision 2026-12-05 (exit 16 = device busy / wrong state, EHEM_ERR_STATE); encedo-hem-c-api 2.0.0-rc1 include/ehem/ehem.h EHEM_ERR_STATE ("HTTP 409 / 503: not initialised, already initialised, busy (software install or the post-init disk format), self-test failure (FLS), object already exists, read-only record, repository not ready or full, ML-DSA lock, remote soft brick", SDK REQ-API-013), docs/API-GUIDE.md "Error model" and the per-binding rows (ehem_device_init 409 + status probe, ehem_ext_validate 409, ehem_logger_get 409, ehem_key_create full storage, ehem_key_update read-only records, ehem_system_selftest one run at a time)
depends_on: ["REQ-TOOL-016", "REQ-TOOL-018", "REQ-TOOL-021", "REQ-TOOL-030"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#3-the-cli"]
---

# Exit 16 - the device is busy or in a state that forbids the operation

When the device refuses an operation because of its state (HTTP 409 or
503), or hem-tool withholds a request because the device's own status or
report shows that the device would refuse it for that reason, every
hem-tool command SHALL exit with code **16** after one stderr line naming
the cause and pointing at `hem-tool status`, except at the two steps
listed below whose own exit codes already name that refusal.

- **Where it arises** (firmware 1.3.x): the login of an uninitialised
  device or of one busy with a software install or the post-init disk
  format; any request during that format (a PPA after `init-device`); a
  self-test failure (FLS) state; a full user key storage (`keys gen`); a
  read-only system record (`keys update` of a TLS / attestation record);
  a descr change on a pairing record; the open log file of the current
  session (`logs get`); a second concurrent `selftest`; a refused reclaim
  (`defrag`); a remote soft brick (503, `status` included); a check-in leg
  the device refuses as busy.
- **Withheld requests** (the device's own data predicts the refusal; no
  request is sent, exit 16 all the same): `init-device` / `init-wizard`
  with `--reboot` while the status still shows the post-init disk format
  (REQ-TOOL-021); `defrag start` when the reclaim report shows records
  failing their check (REQ-TOOL-052); `keys update` of a read-only system
  record or of a pairing record's descr (REQ-TOOL-011).
- **Precedence - the per-command codes that keep their step:**
  - `init-device` / `init-wizard` **3** "already initialised": a 409 on
    the init legs exits 3 when one unauthenticated status read shows the
    device initialised; any other 409 there (busy, an FLS state, the
    status read failing) exits 16 (REQ-TOOL-021).
  - `ext pair` **4** "the device refused the pairing": a 409 on the
    pairing validation (already paired, storage full or not ready, busy -
    the device does not tell them apart) exits 4 (REQ-TOOL-016).
  - Everywhere else - the login and every other step of these two
    commands included - a state refusal is 16. In particular the
    step-failure codes of `cert-install` (4 check-in, 7 install, 8
    reboot) and `recovery` do not absorb it: a busy device is 16 there.
- **Not 16:** a local refusal (exit 2), a device 400 (exit 1,
  REQ-TOOL-037), not found (exit 1), the mobile outcomes (13 / 14 take
  precedence - they come from the phone, not the device state).
- **Message** (7-bit ASCII, stderr): `the device refused this in its
  current state: <detail> - see hem-tool status`,
  with a command-specific line where the cause is known (`logs get`:
  "the log file of the current session is still open - download it after
  the next power-up"; `keys gen`: "the key storage is full - delete keys
  and reclaim the space (defrag)"; `selftest`: "another self-test is
  running"; after `init-device`: "the disks are still being formatted").
- `conformance/exit-codes.json` gains the common code `"16": "the
  device's state forbids the operation (HTTP 409 / 503: busy installing
  or formatting, not initialised, a fault state, storage full, an object
  that already exists, a read-only record) - see hem-tool status"` (not
  "retry later": an existing object or a read-only record never clears
  by waiting). The texts of the two exceptions are owned by REQ-TOOL-016
  and REQ-TOOL-021.

**Rationale:** SDK 2.0 gives the device's state refusals their own
error class; in 1.x they were device errors (exit 1). Most of them
are transient (a format, an install, a concurrent run) or need a
different action than a failure (initialise first, free storage), so
scripts benefit from a code they can retry on. A request hem-tool
withholds because the device's status already says it would be refused
is the same situation one round trip earlier, so it carries the same
code. The two exceptions keep
documented codes whose meaning firmware 1.3.x moved from 406 to 409;
re-numbering them would break scripts for no gain. The mobile codes 13 /
14 established the pattern of a tool-wide code above the per-command
vocabularies (REQ-TOOL-018).

**Acceptance criteria:**
- [ ] Unit (fake transport; the 409 / 503 rows of the SDK's
      tests/unit/test_status_map.c `test_device_table_every_status`): a
      409 to the operation request of `keys list`, `keys gen`, `keys rm`
      (delete), `keys update`, `sign`, `random`, `logs list`, `logs get`,
      `selftest`, `reboot` and `wipe-device` exits 16 with one stderr line
      containing "hem-tool status"; a 409 to the login's challenge GET
      (an uninitialised device) exits 16 for a bearer command.
- [ ] Unit: `status` against a 503 status reply (the SDK's
      test_system.c `test_status_503_soft_brick` shape) exits 16.
- [ ] Unit: `logs get` of the current session's file (409) exits 16 with
      the "after the next power-up" line; `keys gen` with 409 prints the
      storage-full line.
- [ ] Unit: `init-device` - a 409 on the init challenge followed by a
      status reply without `inited` (initialised) exits 3; followed by a
      status reply with `"inited":false` and `"fls_state":4` exits 16;
      followed by a failing status read exits 16 (the probe cases of the
      SDK's tests/unit/test_init.c `test_init_409_status_probe`).
- [ ] Unit: `ext pair` - a 409 on `POST /api/auth/ext/validate` exits 4;
      a 409 on its login exits 16.
- [ ] Unit: `cert-install` with a 409 on the certificate install exits 16,
      not 7.
- [ ] Unit: a mobile timeout / rejection still exits 13 / 14; a device 400
      still exits 1 (REQ-TOOL-037).
- [ ] Unit: the withheld cases - `init-device --reboot` with the format
      never `done` within the (test-shortened) bound, `defrag start` on a
      report with `invalid` > 0, `keys update` of a `CERT,GENERIC_DER`
      record - exit 16 with no request for the withheld operation.
- [ ] `conformance/exit-codes.json` carries 16 under `common`; the C copy
      passes `conformance_sync`, which asserts the value 16 (REQ-TOOL-030).
- [ ] Live (virtual HEM): `logs get <current id>` exits 16.
- [ ] Live, informational (recorded, not a pass condition): whether the
      simulated build formats after the live job's init, and if so the
      exit 16 of a command run while `status` shows a `format` other than
      `done`.
