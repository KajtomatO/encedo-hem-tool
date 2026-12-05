---
id: STEP-T2-090
title: "New commands verify, ecdh and mac gen|verify, and the 45-line top page compactions"
milestone: T2
implementation: c
implements: ["REQ-TOOL-019", "REQ-TOOL-020", "REQ-TOOL-055", "REQ-TOOL-056", "REQ-TOOL-057", "REQ-TOOL-058"]
traces:
  architecture: ["ARCHITECTURE.md#3-the-cli"]
depends_on: ["STEP-T2-080"]
evidence:
  commits: []   # empty until the user commits ([STEP-T2-090] prefix)
  tests: 
    - "2026-12-05 (round-3 ops1 stage): 39/39, 270 cases on four builds - test_verify_tool (6), test_ecdh_tool (5), test_mac_tool (4), test_registry +1 (the top-page rules)."
    - "2026-12-05 live (hosted virtual HEM, policy 0x7, and live3 C): sign|verify on every signing type, flipped message / other key / other ctx -> 3; ecdh raw Z, SHA-256(Z), HKDF equal a host X25519 computation; mac round trips and host HMAC equality; ecdh exit 3 on the policy-none leg (test_ecdh_mac_live)."
    - "./dev test unit: 45/45 CTest entries (298 cmocka cases) on gcc+OpenSSL, --clang, --wolfssl and --asan, no warnings (2026-12-05, after the round-3 review)."
  notes: "Done in the working tree, uncommitted. New files to `git add`: c/src/verify_cmd.c, c/src/verify_cmd.h, c/src/ecdh_cmd.c, c/src/ecdh_cmd.h, c/src/mac_cmd.c, c/src/mac_cmd.h, c/tests/unit/test_verify_tool.c, test_ecdh_tool.c, test_mac_tool.c, tool_run.h."
reopened: []
cancelled: null
---

**Goal:** Signatures are checked by the device, ECDH and HMAC are available from the command line, and the top-level help still fits 45 lines.

**Notes:** PROPOSED step (workplan/T2-proposal) - not in todo/ until the
decomposition is approved (REQUIREMENTS-MANAGEMENT.md section 5.3) and the
REQs it implements are approved. Done in the working tree, uncommitted. New files to `git add`: c/src/verify_cmd.c, c/src/verify_cmd.h, c/src/ecdh_cmd.c, c/src/ecdh_cmd.h, c/src/mac_cmd.c, c/src/mac_cmd.h, c/tests/unit/test_verify_tool.c, test_ecdh_tool.c, test_mac_tool.c, tool_run.h.

**Definition of done**
- [x] unit and live evidence per REQ; the top page equals REQ-TOOL-020 rev 6's block
- [ ] committed with the [STEP-T2-090] prefix; evidence.commits filled
