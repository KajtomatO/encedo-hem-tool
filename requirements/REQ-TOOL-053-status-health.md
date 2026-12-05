---
id: REQ-TOOL-053
title: hem-tool status reports the firmware 1.3.x health and fault fields
status: draft
priority: should
revision: 1   # 2026-12-05: drafted for hem-tool 2.0.0 (SDK 2.0.0-rc1), OTP + SYSTEM group; critique pass the same day: language-neutral wording; this REQ only adds lines after REQ-TOOL-001's fields, whose own 1.3.x revision (https only over http, an absent bootloader group) is a listed follow-up
source: user decision 2026-12-05 (hem-tool 2.0.0 on SDK 2.0.0-rc1 for firmware 1.3.x); encedo-hem-c-api 2.0.0-rc1 include/ehem/system.h ehem_status_info (fls_state with the EHEM_FLS_* bits, cc_mode, format, logger, defrag, keystore, ts / time, fw_upgrade, tts - SDK REQ-SYS-001) and ehem_version_info (fw_major / fw_minor / fw_patch - SDK REQ-SYS-002), docs/COVERAGE.md "status - new keystore, logger, defrag fault strings and the CC-mode mask", docs/FW-1.3.1-DIFFERENCES.md row "GET /api/system/status cc_mode, logger / defrag / keystore, storage, format"
depends_on: ["REQ-TOOL-001", "REQ-TOOL-031", "REQ-TOOL-032", "REQ-TOOL-029"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#3-the-cli"]
---

# hem-tool status reports the firmware 1.3.x health and fault fields

`hem-tool status` SHALL print, after the REQ-TOOL-001 fields, every
firmware 1.3.x health field the device sends, each on its own line with
a short meaning, without changing the command's exit codes.

- **Always** (the required `fls_state`): `health: OK` when 0, else
  `health: FAULT 0x<hex> (<names>) - most operations are refused; see
  hem-tool selftest`, the names from the fault bits (KAT, TRNG,
  temperature, integrity, memory, stack, remote lock).
- **When present:**
  - `cc_mode` - `cc mode: on (every runtime self-test runs)` for 0, else
    `cc mode: off, runtime tests disabled: <KAT, TRNG, temperature,
    integrity>`;
  - `format` - `disk format: statusN (in progress - the device refuses
    everything but status and version until done)` or `disk format:
    done`;
  - `logger` - `audit log: NOT BEING WRITTEN (<value>)` with the value's
    meaning (open / write / rename / mqtt / queue);
  - `defrag` (`service`) - `key storage: LOCKED - a reclaim could not
    finish; key operations fail until Encedo recovers the device`;
  - `keystore` (`broken`) - `key store: broken ranges - the keys in them
    are lost; see hem-tool defrag check`;
  - `ts` - `time: <ts> UTC`; absent on an initialised device - `time: not
    set (hem-tool checkin sets it)`;
  - `fw_upgrade` - `firmware: upgraded since power-up - reboot to run
    it`;
  - `tts` (false) - `trusted time: off`.
- **Firmware line:** `firmware: <fwv> (version <major>.<minor>.<patch>)`
  from the version read REQ-TOOL-031 already makes (no extra request);
  `bootloader: -` when the device sends no bootloader group.
- **Exit codes unchanged:** 0 for a reachable device on supported
  firmware, a FAULT included (`selftest` is the health gate with its
  exit 3); 15 (REQ-TOOL-031), 16 for the soft-brick 503 (REQ-TOOL-032),
  1 unreachable. No credentials, no extra request.
- 7-bit ASCII (REQ-TOOL-029).

**Rationale:** firmware 1.3.x reports its failure states in the
unauthenticated status - a locked key storage after a failed reclaim, a
broken key chain, an audit log that is not being written, the post-init
disk format, a disabled self-test - and today's `status` prints none of
them (nor `fls_state`, a gap since 1.0). `status` is the command an
operator runs first when something fails; without these lines the
cause of a 409 (exit 16, whose message points at `hem-tool status`) is
invisible. The exit code stays as it is so scripts that use `status` as
a reachability probe keep working.

**Acceptance criteria:**
- [ ] Unit (fake transport; the status reply of the SDK's
      tests/unit/test_system.c `test_status_oas_ppa`): stdout contains
      `health: OK`, `cc mode: on` and `disk format: done`, and no
      `LOCKED` / `broken` / `NOT BEING WRITTEN` line; exit 0.
- [ ] Unit (the `STATUS_FAULTS` reply of `test_status_fault_fields`:
      logger "queue", defrag "service", keystore "broken", cc_mode 3,
      fls_state 0x48, fw_upgrade, tts false): one line each for the
      audit log, the locked key storage, the broken ranges, `cc mode: off,
      runtime tests disabled: KAT, TRNG`, `health: FAULT 0x48 (integrity,
      remote lock)`, the firmware upgrade and `trusted time: off`; exit 0.
- [ ] Unit: a status reply without `ts` on an initialised device prints
      `time: not set`; with `ts` prints it.
- [ ] Unit: the version reply `"fwv":"Encedo nGINE FW v1.3.1-sim"` without
      a bootloader group prints `version 1.3.1` and `bootloader: -`; the
      run makes exactly two requests (status, version).
- [ ] Unit: every status line is 7-bit ASCII (the REQ-TOOL-029 check).
- [ ] Live (virtual HEM, integration): `status` exits 0 with `health:
      OK`, `cc mode: on`, `disk format: done` and, after `checkin`, a
      `time:` line.
