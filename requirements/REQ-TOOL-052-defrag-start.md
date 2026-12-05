---
id: REQ-TOOL-052
title: hem-tool defrag start - reclaim the key storage (REBOOTS) after the report and a confirmation
status: draft
priority: should
revision: 1   # 2026-12-05: drafted for hem-tool 2.0.0 (SDK 2.0.0-rc1), OTP + SYSTEM group; critique pass the same day: language-neutral wording, the mobile claim downgraded to 'expected' with an attended criterion, the restart rule of REQ-TOOL-014 rev 3 referenced
source: user decision 2026-12-05 (scope "Everything bound" - new command defrag, the key-storage reclaim); encedo-hem-c-api 2.0.0-rc1 include/ehem/system.h ehem_system_defrag_start (SDK REQ-SYS-017: "DISRUPTIVE: when the device accepts, it REBOOTS ~2 s later - for every user"; every record keeps its KID, label and key material, except the keys inside broken ranges, "LOST for good"; "A reclaim that cannot finish safely locks the key storage (ehem_system_status() defrag "service"; recovered only by Encedo). Run ehem_system_defrag_check() first"; 202 / 200 / 409-with-report / 409 / 503 outcomes; the token cache dropped), ehem_status_info.defrag / keystore; docs/FW-1.3.1-DIFFERENCES.md row "GET /api/system/defrag/start (new in 1.3.0)" (the virtual HEM restarts inside the request, no down gap); ARCHITECTURE.md section 8 confirmation conventions (keys rm YES ritual, wipe-device typed hostname)
depends_on: ["REQ-TOOL-051", "REQ-TOOL-014", "REQ-TOOL-022", "REQ-TOOL-032", "REQ-TOOL-033"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#3-the-cli"]
---

# hem-tool defrag start - reclaim the key storage (REBOOTS) after the report and a confirmation

`hem-tool defrag start [--yes] [--wait]` SHALL request the device's
key-storage reclaim only after it has read and printed the reclaim
report (REQ-TOOL-051), found the storage reclaimable, and obtained the
operator's confirmation.

- **Flow:** firmware check (REQ-TOOL-031) -> one unauthenticated status
  read (its `uptime`, for `--wait`) -> one acquisition for
  `system:config` -> the reclaim report, printed as `defrag check` does
  -> the decision:
  - not reclaimable, `invalid` 0: `nothing to reclaim`, exit 0, no
    request;
  - not reclaimable, `invalid` > 0: the "records fail their check" line,
    exit 16 (the device would refuse, REQ-TOOL-032), no request;
  - reclaimable: the confirmation, then the request.
- **The confirmation** (stderr) states: the device REBOOTS about 2 s after
  the request, for every user, and every session token ends; the whole
  key storage is rewritten at boot; every key keeps its KID, label and
  material; a reclaim that cannot finish safely locks the key storage
  until Encedo recovers the device. Then:
  - `broken` 0: `reclaim now? [y/N]` - only `y` proceeds; `--yes` skips
    the question (scripted maintenance);
  - `broken` > 0: an extra line `the keys in the <n> broken ranges are
    LOST for good`, and the operator types the device hostname (read
    from the device configuration with the same `system:config` bearer)
    - `--yes` does NOT skip it (the `wipe-device` / protected-key
    convention).
  A declined or unanswered confirmation (end of input) exits 3 with
  nothing sent.
- **The request:**
  - accepted (202): stderr `reclaim requested - the device restarts and
    rewrites its key storage`; without `--wait`, exit 0 and the hint
    `when it answers again: hem-tool status, hem-tool defrag check`;
  - nothing to reclaim (200 - the state changed since the report): exit
    0 with `nothing to reclaim`;
  - refused (409 with or without a report, 503): exit 16 with the device library's
    detail;
  - 1 / 13 / 14 / 15 / 2 as for every command.
- **`--wait`:** the restart rule of `reboot --wait` (REQ-TOOL-014),
  bounded at about 180 s; then one more status read: `defrag` `service` -> exit 5 `the reclaim did not finish: the key
  storage is locked - only Encedo can recover it`; otherwise exit 0
  `device back after ~N s` (a `keystore` `broken` field there is
  printed as a warning). No answer in time -> exit 4.
- **Auth:** expected any bearer (passphrase or `--mobile`): the device
  library documents only "scope exactly `system:config`" for the start,
  where it documents "any role" for the check; to be verified on hardware
  with a paired phone - if a mobile bearer is refused, `defrag start`
  moves to the passphrase-only class (REQ-TOOL-019) and `--mobile` is
  refused up front. One acquisition covers the report, the hostname read
  and the request (REQ-TOOL-033). Plain `http://` allowed.
- DISRUPTIVE: the help says so in its summary line, as `reboot`.
- `conformance/exit-codes.json` gains `"defrag start": {"3": "declined at
  the confirmation (nothing sent)", "4": "--wait: the device did not
  answer again in time", "5": "--wait: the device came back with its key
  storage locked (status defrag: service) - only Encedo can recover it"}`.

**Rationale:** deleted keys keep their space until a reclaim, and a full
user storage refuses `keys gen` (409); the reclaim is the remedy, but it
reboots the device for everybody and carries a rare, severe failure mode
(a locked key storage). Printing the plan first and asking keeps the
operator informed; the common case (no keys at risk) is a plain y/N that
`--yes` can script, because it loses nothing - `reboot` has no prompt at
all. When broken ranges exist the reclaim makes their loss final, so the
stronger typed-hostname ritual applies and `--yes` does not bypass it.
Checking first also avoids a pointless reboot request when nothing is
reclaimable. The post-restart status read turns the one failure the
device reports (`defrag: service`) into a distinct exit code.

**Acceptance criteria:**
- [ ] Unit (fake transport; replies of the SDK's tests/unit/test_defrag.c
      `OAS_REPORT` then `test_start_202_report_drops_cache`): stdin `y`
      -> requests in order: version, status, login (challenge + token),
      `GET /api/system/defrag/check`, `GET /api/system/defrag/start`;
      exit 0; stderr contains "restarts".
- [ ] Unit: stdin `n`, empty stdin and `yes` (not `y`) -> exit 3, no
      `defrag/start` request.
- [ ] Unit: `--yes` with a report with `broken` 0 -> no question, the
      start request sent; `--yes` with `"broken":1` -> the hostname
      question still asked (the config reply of the SDK's
      tests/unit/test_config.c `test_config_get_full`); the wrong
      hostname -> exit 3, no start; the right one -> start sent.
- [ ] Unit: the `NOTHING_REPORT` check reply -> exit 0, no start; a check
      reply with `"invalid":2,"reclaimable":false` -> exit 16, no start.
- [ ] Unit (`test_start_200_not_started`): start answering 200 with
      `NOTHING_REPORT` -> exit 0 "nothing to reclaim"; (`test_start_409_report`)
      409 with the invalid report -> exit 16 naming "2 records"; 503 ->
      exit 16.
- [ ] Unit (`--wait`, the restart_wait probe over a fake transport): a
      status reply with a lower uptime, then a status without `defrag`
      -> exit 0; then a status with `"defrag":"service"` -> exit 5; no
      answer within the attempts -> exit 4.
- [ ] Unit: `--mobile` sends exactly one `ext/request` (scope
      `system:config`) for check, config and start.
- [ ] Registry: the summary line says REBOOTS; the help names the
      every-user reboot, the token loss, the kept KIDs, the broken-range
      loss, the locked-storage risk and the `--yes` limit.
- [ ] `conformance/exit-codes.json` lists `defrag start` 3 / 4 / 5; the C
      copy passes `conformance_sync`.
- [ ] Live (virtual HEM, label `disruptive`, the job's own module): with
      an EHEMTEST key created and another deleted, `defrag start --yes
      --wait` exits 0; afterwards `defrag check` reports `deleted: 0`
      and `reclaimable: no`, and `keys list` shows the remaining EHEMTEST
      key with the same KID and label.
- [ ] Attended (physical device, firmware 1.3.x): `defrag start --wait`
      on a device with deleted keys; the restart time and the report
      before / after recorded here.
- [ ] Attended (physical device on firmware 1.3.x, a paired phone):
      `defrag start --mobile` approved on the phone reaches the start
      request (or the device's 403 is recorded and the command is moved to
      the passphrase-only class); recorded here.
