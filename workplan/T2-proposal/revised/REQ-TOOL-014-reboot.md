---
id: REQ-TOOL-014
title: hem-tool reboot - reboot the device; --wait detects the restart by a down gap or a lower uptime
status: draft
priority: should
revision: 3   # 2026-12-05: hem-tool 2.0 (SDK 2.0.0-rc1, firmware 1.3.x) - the restart rule of --wait no longer requires a down gap (the virtual HEM restarts inside the request): a probe that failed and then answers, OR an answer whose uptime is below the one read before; this rule is the one wipe-device --wait (REQ-TOOL-022) and defrag start --wait (REQ-TOOL-052) use; any bearer (the 1.x text said "needs the passphrase"); 409 -> exit 16 (e.g. during the post-init disk format). Meaning change -> draft, section 6.2 impact to run before approval. Rev 2 = 2026-10-27 (STEP-T1-010): moved from encedo-hem-c-api at 1.2.0, text unchanged
source: user decision 2026-07-18 ("add reboot command to hem-tool"); user decision 2026-12-05 (hem-tool 2.0 on firmware 1.3.x; a CI live job on the virtual HEM); encedo-hem-c-api 2.0.0-rc1 KNOWN-ISSUES.md 2.0.0-rc ("Reboots take time" - hem-playground swaps in the new boot inside the reboot request; the --reboot-each entry), tests/disruptive/test_reboot_live.c (accepts an uptime below the one read before), include/ehem/system.h ehem_status_info.uptime (required) and ehem_system_reboot (scope system:config, any role; 409 -> STATE; every reboot ends every token on firmware 1.3.x); REQ-SYS-005 (the binding); moved from encedo-hem-c-api (requirements/REQ-TOOL-014-reboot.md at v1.2.0) by user decision 2026-10-27
depends_on: ["REQ-SYS-005", "REQ-TOOL-031", "REQ-TOOL-032"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#3-the-cli"]
---

# hem-tool reboot - reboot the device; --wait detects the restart by a down gap or a lower uptime

`hem-tool reboot [--wait]` SHALL request a device reboot and, with
`--wait`, return only once the device has restarted - a status probe
failed and a later one answers, or a probe answers with an uptime below
the uptime read before the request - or the bound (about 180 s) has run
out.

- **Before the request** the tool reads the status once (unauthenticated)
  and keeps its uptime as the reference; when that read fails, only the
  down-gap rule applies.
- **Probes** are paced (about 1 s apart, the device library's pacing
  applies) and each uses a short timeout, so a device that is down costs
  little.
- **The same rule** is used by every hem-tool wait for a restart:
  `wipe-device --wait` (REQ-TOOL-022) and `defrag start --wait`
  (REQ-TOOL-052).
- Without `--wait` the tool prints that the reboot was accepted, that
  the device returns in roughly 30-60 s and that every session token of
  every user ends with the reboot, then exits 0.
- **Auth:** any bearer (passphrase or `--mobile`); scope `system:config`.
- **Exit codes:** 0 reboot accepted (with `--wait`: the device came back,
  `device back after ~N s`); 1 login / reboot failure, or the `--wait`
  bound ran out (a distinct message); 2 usage; 16 the device's 409 - for
  example during the post-init disk format (REQ-TOOL-032); the common
  13 / 14 / 15.
- DISRUPTIVE (interrupts the device for all users); `--help` says so.

**Rationale:** operators need a one-command reboot. Rev 1's wait required
seeing the device down first because the firmware keeps answering for
about 2 s after accepting a reboot, which fooled a first implementation
into a false ~0 s success. The virtual HEM (and possibly a fast physical
restart) answers without any down gap, so a down-gap-only wait runs to
its bound there; the uptime comparison - the same fix the SDK's own
reboot test uses - recognises a restart either way and still rejects the
pre-reboot answers (their uptime is higher than the reference).

**Acceptance criteria:**
- [ ] Unit (the restart-wait helper over a scripted probe): probes
      answering with uptime 1000, 1001, then failing, then answering
      uptime 3 -> restarted; probes answering 1000, 1001, then 2 (no
      failure) -> restarted; probes always answering >= 1000 -> not
      restarted when the attempts run out; a failed reference read and
      probes fail-then-answer -> restarted.
- [ ] Unit (fake transport): `reboot` sends one status read, the login and
      `GET /api/system/reboot`; 409 -> exit 16; a `--wait` that never sees
      a restart within the (test-shortened) bound -> exit 1.
- [ ] Unit: `--mobile` is accepted (one `ext/request`, scope
      `system:config`).
- [ ] Live, disruptive label (virtual HEM, the live job's own module):
      `reboot --wait` exits 0 within the bound; the next `keys list`
      succeeds (a new login).
- [ ] Attended (physical device on firmware 1.3.x): `reboot --wait`
      exits 0 with the observed restart time; recorded here.
- [x] (rev 1-2 record, firmware 1.2.2) live 2026-07-18: `reboot --wait`
      returned 0 with "device back after ~13 s"; missing passphrase -> 2;
      `--help` names the disruption; re-run on SDK 2.0 is part of the rev
      3 rework.
