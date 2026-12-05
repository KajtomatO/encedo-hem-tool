---
id: REQ-TOOL-031
title: Firmware check at connect - a device below firmware 1.3.0 ends the run with exit 15
status: draft
priority: must
revision: 1   # 2026-12-05: drafted for hem-tool 2.0 (SDK 2.0.0-rc1); critique pass the same day: the check-in note on the version read, the 1.2.2 attended criterion tied to the final c-v2.0.0
source: user decision 2026-12-05 (hem-tool 2.0.0 supports device firmware 1.3.x only; hem-tool 1.3.0 stays the release for firmware 1.2.2; exit 15 = device firmware not supported, the message points to hem-tool 1.3.0); encedo-hem-c-api 2.0.0-rc1 include/ehem/system.h ehem_system_check_firmware (SDK REQ-SYS-015 - "the SDK never calls it on its own"; "call it once per session, at connect, before cryptographic work"), docs/API-GUIDE.md "Firmware compatibility" and the "Supported firmware" row of "Migrating from 1.x"
depends_on: ["REQ-TOOL-024", "REQ-TOOL-030"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#3-the-cli"]
---

# Firmware check at connect - a device below firmware 1.3.0 ends the run with exit 15

Every hem-tool command that talks to a device SHALL read the device's
firmware version with one unauthenticated request before any
authenticated or state-changing request of the run (in practice: as the
run's first request, `status` excepted), and end the run with exit
code **15**
and a message naming the firmware found, the 1.3.0 minimum and hem-tool
1.3.0 for firmware 1.2.x devices, when that firmware is below 1.3.0 or
carries no readable version.

- **Covered:** every command that contacts the device - the no-credential
  ones (`checkin`, `init-device`, `init-wizard`) and the passphrase-only
  ones (`wipe-device`, `recovery`, `cert-install`, `tls-recover`, `ext
  pair`) included, over `https://` and `http://` alike. Not covered: `keys
  types`, `help`, `--help`, `--version` (no device).
- **`status`** prints its whole report first (status and version, as
  today) and only then ends with exit 15 and the message - an operator
  with an old device still sees what it runs.
- **`init-wizard`** runs the check before its first question (the one
  request before the typed confirmation, REQ-TOOL-028): an operator with
  a 1.2.x device learns it before answering a dozen prompts.
- **`recovery`** runs the check on the first context its probe reaches
  (`https://`, the insecure leg, or `http://`).
- **A check that does not complete** - the device unreachable, a TLS
  failure, a device status - does not end the run: the command's own
  first request meets the same failure and reports it with the command's
  existing exit code (so `recovery`'s 4 / 5 and `cert-install`'s codes keep
  their meaning). An expired device certificate goes through the device
  library's automatic check-in recovery on this request like on any other,
  so for `checkin` and `cert-install` against an expired certificate the
  command's own check-in is the run's second one (harmless; an
  implementation may instead create those contexts without the automatic
  check-in).
- **Newer firmware** (1.4.0, 2.0.0, a `-DIAG` / `-sim` suffix) passes; a
  firmware newer than the SDK knows is the operator's risk (SDK).
- The message is 7-bit ASCII (REQ-TOOL-029), on stderr, e.g.:
  `error: the device firmware is not supported by this hem-tool` /
  `  detail: device firmware v1.2.2 is not supported by encedo-hem 2.x ...` /
  `  this hem-tool needs device firmware 1.3.0 or newer; for a device on
  firmware 1.2.x use hem-tool 1.3.0`.
- `conformance/exit-codes.json` gains the common code
  `"15": "the device firmware is not supported by this hem-tool (below
  1.3.0, or no readable version) - firmware 1.2.x needs hem-tool 1.3.0"`.

**Rationale:** SDK 2.x speaks the firmware 1.3.x protocol only. Against
firmware 1.2.x most bindings fail loudly, but some would run silently
wrong (the SDK names an ECDH-derived encryption or wrap that 1.2.2 would
run without the caller's HKDF context), and the SDK leaves the check to
its consumer. A distinct exit code lets scripts tell "wrong hem-tool for
this device" from a device error, as exit 12 does for the crypto library.
The cost is one unauthenticated `GET /api/system/version` per run.
Refusing an unreadable version as well is the conservative reading of
"not supported": the tool cannot show that the device is 1.3.x.

**Acceptance criteria:**
- [ ] Unit (fake transport, the version reply shape of the SDK's
      tests/unit/test_system.c `test_check_firmware_too_old`): a reply
      `{"hwv":"PPA rev 2.2","fwv":"Encedo nGINE FW v1.2.2"}` ends a
      bearer command (`keys list`) and a no-credential command (`checkin`)
      with exit 15 after exactly one request (`GET /api/system/version`,
      no `Authorization` header), the message naming `1.2.2`, `1.3.0` and
      `hem-tool 1.3.0`.
- [ ] Unit: `fwv` without a version token (`"Encedo nGINE FW"`) -> exit 15
      with the "cannot read the device firmware version" form of the
      message.
- [ ] Unit: `v1.3.0`, `v1.3.1`, `v1.3.1-DIAG`, `v1.3.1-sim` and `v1.4.0`
      pass; the command's own requests follow.
- [ ] Unit: the check request failing (transport error, a 500) does not
      end the run; the command's next request is sent and its failure is
      reported with the command's own exit code.
- [ ] Unit: `status` against a 1.2.2 reply prints the status and version
      lines on stdout, then the message on stderr, and exits 15.
- [ ] Unit: `keys types`, `help`, `--version` send no request.
- [ ] `conformance/exit-codes.json` lists 15 under `common`; the C copy
      passes `conformance_sync` (REQ-TOOL-030).
- [ ] Live (virtual HEM, firmware `v1.3.1-sim`): every command of the live
      suite passes the check (no exit 15).
- [ ] Attended (physical device on firmware 1.2.2 - the second unit before
      its upgrade, or any 1.2.2 device; required before the final
      `c-v2.0.0`, not before an rc - REQ-PKG-003): `hem-tool status` prints
      and exits 15; `hem-tool keys list` exits 15 without logging in.
