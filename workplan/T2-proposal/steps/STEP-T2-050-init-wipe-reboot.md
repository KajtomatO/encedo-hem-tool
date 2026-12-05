---
id: STEP-T2-050
title: "init-device, init-wizard, wipe-device and reboot on firmware 1.3.x - --policy, --factory, the disk0 size in sectors, the CSR as PEM, the post-init format wait, the 409 + status rule, the restart rule of --wait"
milestone: T2
implementation: c
implements: ["REQ-TOOL-014", "REQ-TOOL-021", "REQ-TOOL-022", "REQ-TOOL-028", "REQ-TOOL-034", "REQ-TOOL-035"]
traces:
  architecture: ["ARCHITECTURE.md#3-the-cli"]
depends_on: ["STEP-T2-020"]
evidence:
  commits: []   # empty until the user commits ([STEP-T2-050] prefix)
  tests: 
    - "2026-12-05 (core stage): new verifies tags 021, 028, 034, 035; test_init_tool, test_wizard (version reply first, policy prompts), test_wipe (factory 409 -> 16, 400 -> 1, --factory --mobile -> 2), test_restart_wait."
    - "2026-12-05 live (local hem-playground, two legs): init-device --policy none / 0x7 (raw_ecdh warning), --master-generate, --gen-csr --csr-out (PEM parsed by openssl req), --reboot (reboot_required=no on the sim); init again -> 3; wipe --wait 'wrong.host' -> 3, hostname -> 0; wipe --factory --wait -> https: no; init-wizard on stdin (policy answers, typed BIP39 words, nothing echoed); reboot --wait (lower uptime and settle paths)."
    - "2026-12-05 c/tests/disposable test_reboot_disposable, test_wipe_disposable (classic and factory) green in both CI-replay legs."
    - "./dev test unit: 45/45 CTest entries (298 cmocka cases) on gcc+OpenSSL, --clang, --wolfssl and --asan, no warnings (2026-12-05, after the round-3 review)."
  notes: "Done in the working tree, uncommitted. Modified: init_cmd.{c,h}, wizard.c, wipe.{c,h}, main.c (reboot), registry.c. REQ-TOOL-021's next-step criterion stays OPEN (DECISIONS item 33); the disk0 default outcome needs the user's confirmation (decision 6). Not observable on the simulator: reboot_required=yes, init exit 4 / 5, the format race."
reopened: []
cancelled: null
---

**Goal:** A firmware 1.3.x device is initialised, wiped (classic or factory) and rebooted by hem-tool with the outcomes the device actually has, including the post-init disk format and a restart the virtual HEM performs inside the request.

**Notes:** PROPOSED step (workplan/T2-proposal) - not in todo/ until the
decomposition is approved (REQUIREMENTS-MANAGEMENT.md section 5.3) and the
REQs it implements are approved. Done in the working tree, uncommitted. Modified: init_cmd.{c,h}, wizard.c, wipe.{c,h}, main.c (reboot), registry.c. REQ-TOOL-021's next-step criterion stays OPEN (DECISIONS item 33); the disk0 default outcome needs the user's confirmation (decision 6). Not observable on the simulator: reboot_required=yes, init exit 4 / 5, the format race.

**Definition of done**
- [x] unit tests per REQ; the live init / wipe / wizard / reboot runs on the local playground
- [ ] the user's confirmation of the disk0 default and of the tls-recover next step
- [ ] committed with the [STEP-T2-050] prefix; evidence.commits filled
