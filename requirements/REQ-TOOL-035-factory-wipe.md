---
id: REQ-TOOL-035
title: wipe-device --factory - the factory wipe behind the same typed-hostname confirmation
status: draft
priority: should
revision: 1   # 2026-12-05: drafted for hem-tool 2.0 (SDK 2.0.0-rc1); critique pass the same day: the shared behaviour referenced, not restated
source: user decision 2026-12-05 (scope "Everything bound": "wipe-device --factory"); encedo-hem-c-api 2.0.0-rc1 include/ehem/system.h ehem_system_wipeout(ctx, ehem_wipe_mode) and ehem_wipe_mode (EHEM_WIPE_FACTORY = {"wipeout":"factory"}: the classic wipe plus, on a PPA, a format of the internal disk - the Encedo Manager web UI, the /tmp TLS files, uploads, certificates and logs; an EPA treats it as classic; "for a change of owner whose own domain must not inherit the previous TLS files, or for a device in a bad state"), docs/API-GUIDE.md row ehem_system_wipeout, docs/FW-1.3.1-DIFFERENCES.md (2026-11-29 row: after a factory wipe status over http reports https false)
depends_on: ["REQ-TOOL-022"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#3-the-cli"]
---

# wipe-device --factory - the factory wipe behind the same typed-hostname confirmation

`hem-tool wipe-device --factory` SHALL request the factory wipe instead
of the classic one, after the same typed-hostname confirmation as
REQ-TOOL-022, whose prompt then names what the factory wipe erases
beyond the classic wipe.

- **What it erases** (firmware 1.3.1), shown before the confirmation:
  everything the classic wipe erases (REQ-TOOL-022) and, on a PPA, the
  whole internal disk - the Encedo Manager web UI (to be uploaded again),
  the TLS key and certificate files, uploads, stored certificates and
  the audit logs. The device then has no TLS at all: it answers over
  `http://` only until it is initialised again and its TLS restored. An
  EPA performs a classic wipe (the prompt says so in one line).
- **When to use it** (help text): a change of owner, whose domain must
  not inherit the previous TLS files, or a device in a bad state; the
  classic wipe stays the default.
- **Same command otherwise:** as REQ-TOOL-022 (its `--wait` then polls
  over `http://`, the only scheme left). The success line names the
  mode: `factory wipe accepted ...`.
- `--factory` has no short form and is not an environment setting: the
  mode is chosen on the command line of the run that is confirmed.

**Rationale:** firmware 1.3.x splits the wipe in two: the classic wipe
keeps a PPA's TLS files and web UI (so HTTPS answers again until the
re-initialisation), the factory wipe formats the internal disk as well.
The factory wipe is the right reset before handing a device to someone
else, and the way out of a corrupted disk; offering it behind the
existing confirmation keeps one destructive command with one ritual
rather than two.

**Acceptance criteria:**
- [ ] Unit (fake transport, the body check of the SDK's
      tests/unit/test_config.c `test_wipeout_factory_body`): with
      `--factory` and the correct hostname typed, exactly one `POST
      /api/system/config` with the body `{"wipeout":"factory"}` is sent;
      without `--factory` the body is `{"wipeout":true}`.
- [ ] Unit: with `--factory` the prompt text names the web UI, the TLS
      files and the logs before the hostname question; a wrong hostname ->
      exit 3 with zero writes.
- [ ] Unit: a 409 to the factory wipe -> exit 16; a 400 -> exit 1.
- [ ] Unit: `--factory --mobile` -> exit 2 before any traffic (the
      passphrase-only rule, unchanged).
- [ ] Registry: `--factory` in wipe-device's options with what it erases
      and when to use it.
- [ ] Live, disposable class (virtual HEM, the live job's last step, on
      the module the job created): `wipe-device --factory --wait` exits 0;
      `status` over `http://` then shows `inited: no` and `https: no`; the
      job initialises the module again.
- [ ] Attended (physical PPA, firmware 1.3.x): factory wipe, then the
      Manager web UI is gone and `status` over `http://` shows `https:
      no`; recorded here.
