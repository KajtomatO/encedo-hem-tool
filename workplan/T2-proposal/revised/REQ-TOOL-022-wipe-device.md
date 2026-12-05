---
id: REQ-TOOL-022
title: hem-tool wipe-device - device wipe with an unbypassable confirmation
status: draft
priority: should
revision: 4   # 2026-12-05: hem-tool 2.0 (SDK 2.0.0-rc1, firmware 1.3.x) - identity without devid (removed by firmware 1.3.0), what the classic wipe erases on 1.3.x (a PPA keeps its TLS files and web UI), the wipe mode (classic default, --factory in REQ-TOOL-035), --wait without a required down gap, 409 -> exit 16; critique pass the same day: the restart rule referenced from REQ-TOOL-014 rev 3. Meaning change -> draft. Rev 3 = 2026-10-27 (STEP-T1-010): moved from encedo-hem-c-api at 1.2.0, text unchanged. Rev 2 = 2026-10-10: user decision "remove any hints about recovery" (kept)
source: user decision 2026-10-07 (M10: "add both init-device and wipe-device to the tool"; attended-only); user decision 2026-12-05 (hem-tool 2.0 on firmware 1.3.x, wipe-device --factory, exit 16); encedo-hem-c-api 2.0.0-rc1 include/ehem/system.h ehem_system_wipeout(ctx, mode) ("EHEM_WIPE_CLASSIC: the configuration ... and the key flash ...; on a PPA /x509 and /app are emptied, while /tmp (the TLS key and certificate files of the device's domain) and the web UI are KEPT"; works in an FLS state and over http://; 400 -> ARG, 403 -> SCOPE_DENIED, 409 -> STATE; sub "U" or "M" only) and ehem_config_info ("The 1.x member devid is gone ... instanceid is the device identity"); SDK KNOWN-ISSUES 2.0.0-rc (the virtual HEM restarts without a down gap); ARCHITECTURE.md section 3 (the confirmation convention); rev 2: user decision 2026-10-10; moved from encedo-hem-c-api by user decision 2026-10-27
depends_on: ["REQ-SYS-014", "REQ-TOOL-014", "REQ-TOOL-018", "REQ-TEST-007", "REQ-TOOL-031", "REQ-TOOL-032"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#3-the-cli", "ARCHITECTURE.md#7-milestones"]
---

# hem-tool wipe-device - device wipe with an unbypassable confirmation

`hem-tool wipe-device [--factory] [--wait]` SHALL wipe the device only
after an interactive confirmation that no option satisfies: the tool
prints the device's identity (hostname and `instanceid` from the device
configuration) and what the chosen wipe erases, and proceeds only when
the operator types that hostname exactly.

- **Auth:** passphrase only - firmware 1.3.x demands token `sub` U or M
  for the wipe (a config write), so `--mobile` is rejected up front
  (REQ-TOOL-018), exit 2.
- **Modes:** the classic wipe by default; `--factory` selects the factory
  wipe (REQ-TOOL-035).
- **What the classic wipe erases** (firmware 1.3.1), shown before the
  confirmation and in the help: the configuration, the user and master
  passwords, the whole key storage - every key, the paired phones, the
  device's TLS key and certificate records - and the device policy. A PPA keeps its internal disk: the Encedo
  Manager web UI and its TLS files, so it answers over HTTPS again while
  uninitialised (use `--factory` to erase those too).
- **Flow:** firmware check (REQ-TOOL-031) -> login -> configuration read
  (identity) -> confirmation -> the wipe -> "wipe accepted; the device
  erases its configuration and restarts in ~2 s". With `--wait`: poll
  the status over the device's `http://` URL (bounded, ~180 s) until it
  has restarted by the rule of REQ-TOOL-014 (the uptime read before the
  wipe is the reference), then print that it is uninitialised and point
  at `init-device` (over `http://`). Neither the output nor the help points at `recovery` /
  `tls-recover` (rev 2, user decision 2026-10-10; on firmware 1.3.x the
  HTTPS hint belongs to `init-device`, REQ-TOOL-021).
- **Works** on a device in a self-test failure (FLS) state - the way out
  of a key storage that fails its check at every boot - and over
  `http://`.
- **Exit codes:** 0 = wipe accepted (and, with `--wait`, the device came
  back); 1 = login / device failure (a 400 included, REQ-TOOL-037); 2 =
  usage; 3 = confirmation declined; 4 = `--wait` timeout; common: 15
  (firmware), 16 (409: a software install or a disk format in progress).
- DISRUPTIVE and irreversible; `--help` says so and names what each mode
  erases.

**Rationale:** the wipe is the most destructive call in the API and the
precondition for re-initialisation. The typed-hostname confirmation
reuses the protected-key idea (explicit, per-target, no `--yes`) with a
stronger token than `YES`, because the target is the whole device. Rev 4
follows firmware 1.3.x: `devid` no longer exists, the classic wipe keeps
a PPA's disk (rev 3's "HTTPS is gone with the TLS material" is false
there), a second mode exists, and a busy device refuses with 409.

**Acceptance criteria:**
- [ ] Unit (fake transport, firmware 1.3.x replies; the config shape of
      the SDK's tests/unit/test_config.c `test_config_get_full`, the
      wipe statuses of `test_wipeout_200_drops_session` /
      `test_wipeout_409_state`): declined -> exit 3 with zero device
      writes; wrong hostname -> exit 3; correct hostname -> exactly one
      `POST /api/system/config` with `{"wipeout":true}`; the prompt shows
      hostname and instanceid and no `devid` line; `--mobile` -> exit 2
      naming the sub="U" constraint; 409 -> exit 16; 400 -> exit 1.
- [ ] Unit: `--wait` - status replies down then up -> exit 0; replies
      always up with an uptime below the pre-wipe one -> exit 0; never
      restarted within the (test-shortened) bound -> exit 4.
- [ ] Unit: the classic prompt names the keys, the paired phones and the
      policy and says a PPA keeps its web UI and TLS files.
- [ ] Rev 2 (kept): neither the output nor the help mentions `recovery`
      / `tls-recover`.
- [ ] Live, disposable class (virtual HEM, the live job's last step, on
      the module the job created): `printf '<host>\n' | wipe-device
      --wait` exits 0, `status` over `http://` shows `inited: no`; the
      job initialises the module again.
- [ ] Attended (REQ-TEST-007, physical device on firmware 1.3.x): date,
      device, typed confirmation, observed restart, the device back
      uninitialised with HTTPS still answering (PPA, classic); recorded
      here.
- [ ] `--help` and the per-command help (REQ-TOOL-020) document the
      confirmation, both modes, the irreversibility and the follow-up
      command.
