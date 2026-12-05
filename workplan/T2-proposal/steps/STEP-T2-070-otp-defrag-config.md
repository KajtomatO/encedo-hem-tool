---
id: STEP-T2-070
title: "New commands otp code|verify|derive, defrag check|start and config"
milestone: T2
implementation: c
implements: ["REQ-TOOL-048", "REQ-TOOL-049", "REQ-TOOL-050", "REQ-TOOL-051", "REQ-TOOL-052", "REQ-TOOL-054"]
traces:
  architecture: ["ARCHITECTURE.md#3-the-cli"]
depends_on: ["STEP-T2-020"]
evidence:
  commits: []   # empty until the user commits ([STEP-T2-070] prefix)
  tests: 
    - "2026-12-05 (otpsys stage): 34/34, 238 cases on four builds - test_otp_tool (10), test_defrag_tool (9), test_config_tool (4), test_registry +2."
    - "2026-12-05 live (local hem-playground): otp code HOTP / TOTP equal the independent RFC 4226 / 6238 values; otp verify 0 / 3 / 4; otp derive KID == SHA-1(seed)[:16] computed independently; defrag check / start --wait (keys identical afterwards); config before init -> 16, after init the policy names."
    - "2026-12-05 c/tests/integration test_kdf_otp_live, test_system_live and c/tests/disposable test_defrag_disposable green in both CI-replay legs."
    - "./dev test unit: 45/45 CTest entries (298 cmocka cases) on gcc+OpenSSL, --clang, --wolfssl and --asan, no warnings (2026-12-05, after the round-3 review)."
  notes: "Done in the working tree, uncommitted. New files to `git add`: c/src/otp_cmd.c, c/src/otp_cmd.h, c/src/defrag_cmd.c, c/src/defrag_cmd.h, c/src/config_cmd.c, c/src/config_cmd.h, c/tests/unit/test_otp_tool.c, test_defrag_tool.c, test_config_tool.c. Open: --mobile for defrag start / config on hardware (DECISIONS item 42)."
reopened: []
cancelled: null
---

**Goal:** One-time passwords from a device seed, the key-storage reclaim and the read-only configuration view are hem-tool commands with their own exit codes and confirmations.

**Notes:** PROPOSED step (workplan/T2-proposal) - not in todo/ until the
decomposition is approved (REQUIREMENTS-MANAGEMENT.md section 5.3) and the
REQs it implements are approved. Done in the working tree, uncommitted. New files to `git add`: c/src/otp_cmd.c, c/src/otp_cmd.h, c/src/defrag_cmd.c, c/src/defrag_cmd.h, c/src/config_cmd.c, c/src/config_cmd.h, c/tests/unit/test_otp_tool.c, test_defrag_tool.c, test_config_tool.c. Open: --mobile for defrag start / config on hardware (DECISIONS item 42).

**Definition of done**
- [x] unit tests; live otp / defrag / config on the playground
- [ ] --mobile for defrag start / config checked on hardware (or the class changed)
- [ ] committed with the [STEP-T2-070] prefix; evidence.commits filled
