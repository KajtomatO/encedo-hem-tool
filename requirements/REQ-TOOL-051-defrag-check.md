---
id: REQ-TOOL-051
title: hem-tool defrag check - the key-storage reclaim report, exit 3 on a key-storage fault
status: draft
priority: should
revision: 1   # 2026-12-05: drafted for hem-tool 2.0.0 (SDK 2.0.0-rc1), OTP + SYSTEM group
source: user decision 2026-12-05 (scope "Everything bound" - new command defrag, the key-storage reclaim); encedo-hem-c-api 2.0.0-rc1 include/ehem/system.h ehem_defrag_report, ehem_system_defrag_check (SDK REQ-SYS-016: GET /api/system/defrag/check, scope exactly "system:config", a dry run - "nothing is written, nothing is audit-logged", the key-storage lock held during the walk, ~144 KB device heap, 409 / 503 -> EHEM_ERR_STATE), KNOWN-ISSUES.md "The key store is append-only until a reclaim (defrag/start)", docs/FW-1.3.1-DIFFERENCES.md row "GET /api/system/defrag/check (new in 1.3.0)"
depends_on: ["REQ-TOOL-031", "REQ-TOOL-032", "REQ-TOOL-033"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#3-the-cli"]
---

# hem-tool defrag check - the key-storage reclaim report, exit 3 on a key-storage fault

`hem-tool defrag check` SHALL print the device's key-storage reclaim
report - a dry run that writes nothing - with one verdict line, and exit
3 when the report shows a key-storage fault: records failing their
record check (`invalid` > 0) or broken key-chain ranges (`broken` > 0).

- **Background (help text):** the key storage is an append-only log; a
  deleted key (`keys rm`) leaves a hole that is not reused until a
  reclaim (`defrag start`, REQ-TOOL-052) slides the live records down.
  The check computes that plan without changing anything.
- **Output** (stdout, 7-bit ASCII, one member per line; a member the
  device did not send prints `-`):
  `used: <bytes> bytes, <keys> keys` / `deleted: <n> records, <bytes>
  bytes` / `invalid: <n> records failing their check` / `duplicates:
  <n>` / `broken: <n> ranges, <bytes> bytes (the keys in them are lost)`
  / `reserved: <idle|ours|erased|foreign|...>`, then the verdict:
  - `reclaimable: yes, <reclaimable_size> bytes - hem-tool defrag start
    reclaims them (it REBOOTS the device)`;
  - `reclaimable: no - nothing worth reclaiming` (invalid 0);
  - `reclaimable: no - <invalid> records fail their check; the device
    refuses a reclaim`.
  With `broken` > 0 an extra line: `<broken> broken ranges: their keys
  are lost; only a reclaim removes the ranges`. With `reserved` `ours`:
  `a reclaim is pending or was interrupted`.
- **Side effects:** none written, none logged; while it runs the device
  holds the key-storage lock (key operations wait) - the help says so.
  Safe on a shared device.
- **Auth:** any bearer (passphrase or `--mobile`); scope exactly
  `system:config` (one login or one push). Plain `http://` allowed.
- **Exit codes:** 0 the report, no fault; 3 the report shows `invalid` >
  0 or `broken` > 0; 16 the device's 409 (busy, not initialised, key
  storage not ready) or 503 (`not enough free RAM for the reclaim check
  now (retry later), or it is remotely locked`), REQ-TOOL-032; 1 a
  device / protocol failure; 2 / 13 / 14 / 15 as for every command.
- `conformance/exit-codes.json` gains `"defrag check": {"3": "the report
  shows a key-storage fault: records failing their check (a reclaim is
  refused) or broken key-chain ranges (their keys are lost)"}`.

**Rationale:** firmware 1.3.x reclaims deleted-key space only on request,
and the request reboots the device; the operator needs the plan first.
The SDK's own CI module showed about 70 KB of holes after every suite
run (FW-1.3.1-DIFFERENCES N8), so the report is the routine maintenance
view, the place where `selftest`'s repo counters (a percentage and free
32-byte chunks) become a decision. Exit 3 mirrors `selftest` ("ran, but
the device reports a fault"): scripts can gate on key-storage health
without parsing text.

**Acceptance criteria:**
- [ ] Unit (fake transport; the SDK's tests/unit/test_defrag.c
      `OAS_REPORT` reply to `GET /api/system/defrag/check`): stdout
      carries `used: 114848 bytes, 243 keys`, `deleted: 46 records,
      12352 bytes`, `reclaimable: yes, 12352 bytes`; exit 0; exactly one
      acquisition for `system:config` and one GET.
- [ ] Unit: the `NOTHING_REPORT` reply -> `reclaimable: no - nothing worth
      reclaiming`, exit 0; the report with `"invalid":2,
      "reclaimable":false` -> the "fail their check" verdict, exit 3; the
      report with `"broken":1,"broken_size":4096` -> the broken-ranges
      line, exit 3.
- [ ] Unit (`test_check_optional_members`): a report without `broken` /
      `reserved` prints `-` for them and exits 0.
- [ ] Unit (`test_check_statuses`): 409 -> exit 16; 503 -> exit 16 with the
      free-RAM detail; 403 -> exit 1; a 200 without `reclaimable` -> exit 1.
- [ ] Unit: `--mobile` sends one `ext/request` with scope `system:config`.
- [ ] Registry: per-command help explains the append-only storage, the
      dry run, the lock, and points at `defrag start`.
- [ ] `conformance/exit-codes.json` lists `defrag check` 3; the C copy
      passes `conformance_sync`.
- [ ] Live (virtual HEM, integration - read-only, allowed on a shared
      module): after `keys gen` + `keys rm` of an EHEMTEST key, `defrag
      check` exits 0 and reports `deleted` >= 1.
