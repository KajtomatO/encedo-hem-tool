---
id: STEP-T2-010
title: "SDK 2.0.0-rc1 port - the split pin (version 2.0.0 + label 2.0.0-rc1), the rc guard in package.sh, the compile breaks, the restart rule helper, status in hem-tool-core, the tls-recover format wait and the firmware 1.3.x stored certificate renewal (cert-install, recovery)"
milestone: T2
implementation: c
implements: ["REQ-PKG-001", "REQ-PKG-003", "REQ-TOOL-003", "REQ-TOOL-015", "REQ-TOOL-023"]
traces:
  architecture: ["ARCHITECTURE.md#5-implementations", "ARCHITECTURE.md#1-decisions-fixed"]
depends_on: []
evidence:
  commits: []   # empty until the user commits ([STEP-T2-010] prefix)
  tests: 
    - "2026-12-05 (port + its review round): ./dev test unit 24/24 on gcc+OpenSSL, --clang, --wolfssl, --asan (19 unit binaries, tool_startup_cli, 4 gates); new cases in test_restart_wait (settle, status), test_wipe (settle), test_tool_m7 (logs get 409), test_wizard (format running), test_recovery (stored renewal, refused stored reboot); test_cert_install test_checkin_stored_reboots_only / test_checkin_refused_installs; test_recover test_format_wait (verifies: REQ-TOOL-015, REQ-TOOL-032)."
    - "2026-12-05: package.sh against the published encedo-hem-2.0.0-rc1-linux-x86_64 (fetch-sdk.sh verified it against the SDK release SHA256SUMS): glibc-only, no wolfSSL, `--version` sdk line `encedo-hem 2.0.0`, status against a closed port exit 1, null-provider OPENSSL_CONF exit 12; with RELEASE_TAG=c-v1.3.0 refused ('cannot ship on the SDK release candidate 2.0.0-rc1'); a final-named rc package refused by the README.txt check."
    - "2026-12-05 live (hosted virtual HEM, fw 1.3.1-sim): ./dev test it --virtual 2/2; status, keys list, random, logs list, selftest, keys types; sign --raw P-256 verified with python cryptography."
    - "./dev test unit: 45/45 CTest entries (298 cmocka cases) on gcc+OpenSSL, --clang, --wolfssl and --asan, no warnings (2026-12-05, after the round-3 review) - the final tree, which still contains this step's work."
    - "2026-12-13 (the SDK's final v2.0.0): c/sdk at v2.0.0 (e7229ea), HEM_TOOL_SDK_TAG 2.0.0; a fresh submodule-mode configure passes the version and tag checks; ./dev test unit 45/45 on gcc+OpenSSL, --clang, --wolfssl and --asan (2026-12-13, the working tree on the SDK's final v2.0.0); package mode against the published encedo-hem-2.0.0-linux-x86_64 (fetch-sdk.sh checksum OK): RELEASE_TAG=c-v2.0.0-rc2 builds - glibc only, no wolfSSL, `--version` sdk line `encedo-hem 2.0.0`, closed port exit 1, null-provider OPENSSL_CONF exit 12; the rc guard unchanged (c-v2.0.0 on a 2.0.0-rcN label still refused)."
  notes: "Done in the working tree, uncommitted (scratchpad port-notes.md). Not run here: Windows (MSYS2) - mingw -fsyntax-only -Werror clean on the changed sources; the CI pin step reports pin/label on the first push. New files to `git add`: c/src/restart_wait.c, c/src/restart_wait.h, c/src/status_cmd.c, c/src/status_cmd.h, c/tests/unit/test_restart_wait.c (with the modified c/sdk gitlink, c/cmake/sdk-version.cmake, c/CMakeLists.txt, c/tests/CMakeLists.txt, c/tests/unit/CMakeLists.txt, c/scripts/release/fetch-sdk.sh, c/scripts/release/package.sh, .github/workflows/c-ci.yml (pin step), c/dev (--virtual), c/src/{cert_install,recover,recovery,init_cmd,wipe,ext_cmd,logs,keys,random,sign,keytypes,selftest,tool_auth,main,registry}.c). main.c, registry.c and tool_auth.c also carry later steps' work - see STEPS.md 'Commits'."
reopened: []
cancelled: null
---

**Goal:** hem-tool builds and its unit suite passes against encedo-hem-c-api 2.0.0-rc1 in submodule mode and against the published 2.0.0-rc1 package in package mode; the pin holds the API version and the release label apart, and a final c-v tag cannot ship on an rc SDK; every existing command keeps working on a firmware 1.3.x device (the virtual HEM), including the firmware 1.3.x certificate paths of cert-install / recovery and the post-init disk format of tls-recover.

**Notes:** PROPOSED step (workplan/T2-proposal) - not in todo/ until the
decomposition is approved (REQUIREMENTS-MANAGEMENT.md section 5.3) and the
REQs it implements are approved. Done in the working tree, uncommitted (scratchpad port-notes.md). Not run here: Windows (MSYS2) - mingw -fsyntax-only -Werror clean on the changed sources; the CI pin step reports pin/label on the first push. New files to `git add`: c/src/restart_wait.c, c/src/restart_wait.h, c/src/status_cmd.c, c/src/status_cmd.h, c/tests/unit/test_restart_wait.c (with the modified c/sdk gitlink, c/cmake/sdk-version.cmake, c/CMakeLists.txt, c/tests/CMakeLists.txt, c/tests/unit/CMakeLists.txt, c/scripts/release/fetch-sdk.sh, c/scripts/release/package.sh, .github/workflows/c-ci.yml (pin step), c/dev (--virtual), c/src/{cert_install,recover,recovery,init_cmd,wipe,ext_cmd,logs,keys,random,sign,keytypes,selftest,tool_auth,main,registry}.c). main.c, registry.c and tool_auth.c also carry later steps' work - see STEPS.md 'Commits'.


**Update 2026-12-13:** the pin is now the SDK's final v2.0.0 (label `2.0.0`, c/sdk at v2.0.0, uncommitted; REQ-PKG-001 rev 3, REQ-PKG-003 rev 6). The SDK changed nothing under `src/` since rc1; the rc1 records below stay as the history of this step. The final-pin evidence also counts for STEP-T2-140.
**Definition of done**
- [x] c/sdk at v2.0.0-rc1; HEM_TOOL_SDK_VERSION 2.0.0 + HEM_TOOL_SDK_TAG 2.0.0-rc1; configure refuses a bad label / a submodule on another tag
- [x] package.sh: README.txt names the SDK label; a final c-v tag refuses an -rc label (dry run 2026-12-05)
- [x] unit suite green on four builds; the live smoke on the hosted virtual HEM
- [ ] the CI pin step on the first push reports pin=2.0.0 label=2.0.0-rc1 on every leg (run id here; the rc1 pin - superseded by the final pin below)
- [x] (2026-12-13) pin moved to the SDK's final v2.0.0: HEM_TOOL_SDK_TAG 2.0.0, c/sdk at v2.0.0; configure, unit suite (four builds) and package mode green locally
- [ ] the CI pin step reports pin=2.0.0 label=2.0.0 on every leg (run id here)
- [ ] committed with the [STEP-T2-010] prefix; evidence.commits filled
