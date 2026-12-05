---
id: STEP-T2-110
title: "The live suite and the CI live job - integration tests per command family, the disposable and physical labels, ./dev playground, the c-ci.yml `live` job (dispatch + c-v* tags, policy legs none / all three), the ci_workflow gate"
milestone: T2
implementation: c
implements: ["REQ-PKG-004", "REQ-PKG-005", "REQ-TOOL-014"]
traces:
  architecture: ["ARCHITECTURE.md#4-testing-policy", "ARCHITECTURE.md#5-implementations"]
depends_on: ["STEP-T2-060", "STEP-T2-070", "STEP-T2-100"]
evidence:
  commits: []   # empty until the user commits ([STEP-T2-110] prefix)
  tests: 
    - "2026-12-05 (round-3 live-tests stage): 45/45, 298 cases on four builds (+test_reboot_tool 4, +ci_workflow); labels integration 10, disposable 4, physical 1, disruptive 0."
    - "2026-12-05 local replay of the c-ci.yml live job, both legs (policy none / all three; hem-playground f475f49): integration 10/10, disposable 4/4, leak check clean, ~206 s per leg (live3 notes A); ./dev test it --virtual 10/10 on the hosted module."
    - "2026-12-05: the physical test skips (77) on a -sim firmware; ci_workflow fails on a copy with -L physical, a branch ref: or fail-fast: true."
  notes: "Done in the working tree, uncommitted. Remaining: (1) the `implements: REQ-PKG-005` keyword in c-ci.yml (line 216 has the REQ id without it - IMPACT-ANALYSIS section 6 item 1); (2) the first real workflow_dispatch of the live job (deps install and cold build times); (3) the REQ-PKG-004 'rev 4' comments (DECISIONS item 50). New files to `git add`: c/src/reboot_cmd.c, c/src/reboot_cmd.h, c/tests/support/ (hem_live.h), c/tests/integration/test_keys_live.c, test_sign_verify_live.c, test_kem_live.c, test_kdf_otp_live.c, test_ecdh_mac_live.c, test_cipher_live.c, test_attest_live.c, test_system_live.c, c/tests/disposable/ (CMakeLists.txt, hem_disposable.h, test_reboot_disposable.c, test_defrag_disposable.c, test_wipe_disposable.c), c/tests/physical/CMakeLists.txt, c/tests/unit/test_reboot_tool.c, c/tests/unit/check_ci_workflow.cmake. Already staged: the git mv c/tests/disruptive/test_cert_install_live.c -> c/tests/physical/ (its later edits are unstaged - `git add` it again) and the deleted c/tests/disruptive/CMakeLists.txt."
reopened: []
cancelled: null
---

**Goal:** Every rc is proven the way the SDK proves its own: a CI job creates a fresh virtual HEM per policy leg, initialises it with hem-tool, runs the integration and then the disposable label against it, and removes it; the same runs locally with ./dev playground.

**Notes:** PROPOSED step (workplan/T2-proposal) - not in todo/ until the
decomposition is approved (REQUIREMENTS-MANAGEMENT.md section 5.3) and the
REQs it implements are approved. Done in the working tree, uncommitted. Remaining: (1) the `implements: REQ-PKG-005` keyword in c-ci.yml (line 216 has the REQ id without it - IMPACT-ANALYSIS section 6 item 1); (2) the first real workflow_dispatch of the live job (deps install and cold build times); (3) the REQ-PKG-004 'rev 4' comments (DECISIONS item 50). New files to `git add`: c/src/reboot_cmd.c, c/src/reboot_cmd.h, c/tests/support/ (hem_live.h), c/tests/integration/test_keys_live.c, test_sign_verify_live.c, test_kem_live.c, test_kdf_otp_live.c, test_ecdh_mac_live.c, test_cipher_live.c, test_attest_live.c, test_system_live.c, c/tests/disposable/ (CMakeLists.txt, hem_disposable.h, test_reboot_disposable.c, test_defrag_disposable.c, test_wipe_disposable.c), c/tests/physical/CMakeLists.txt, c/tests/unit/test_reboot_tool.c, c/tests/unit/check_ci_workflow.cmake. Already staged: the git mv c/tests/disruptive/test_cert_install_live.c -> c/tests/physical/ (its later edits are unstaged - `git add` it again) and the deleted c/tests/disruptive/CMakeLists.txt.

**Definition of done**
- [x] labels and gates as REQ-PKG-004 rev 3; ci_workflow green
- [x] local replay of both legs green
- [ ] implements: REQ-PKG-005 tag in c-ci.yml
- [ ] first workflow_dispatch of the live job green (run id here)
- [ ] committed with the [STEP-T2-110] prefix; evidence.commits filled
