---
id: STEP-T2-060
title: "New commands hpke seal|open, xwing pub|encaps|decaps and kdf, with the hem-tool-hpke-v1 envelope and its conformance vectors"
milestone: T2
implementation: c
implements: ["REQ-TOOL-041", "REQ-TOOL-042", "REQ-TOOL-043", "REQ-TOOL-044", "REQ-TOOL-045", "REQ-TOOL-046", "REQ-TOOL-047"]
traces:
  architecture: ["ARCHITECTURE.md#3-the-cli", "ARCHITECTURE.md#2-specification-and-conformance"]
depends_on: ["STEP-T2-020"]
evidence:
  commits: []   # empty until the user commits ([STEP-T2-060] prefix)
  tests: 
    - "2026-12-05 (crypto stage): 31/31, 213 cases on four builds - test_hpke_envelope (3, reads conformance/hpke-envelope.json), test_hpke_tool (12, +mobile cases in the review round), test_xwing_tool (10), test_kdf_tool (4)."
    - "2026-12-05 live (local hem-playground and the hosted virtual HEM): hpke seal -> open round trips on 9 suites; interop with an independent RFC 9180 implementation both ways; xwing encaps / decaps shared secrets equal, implicit rejection on a tampered ct; kdf HKDF / SP800-108 repeatable; secret files 0600, existing path -> 2."
    - "2026-12-05 c/tests/integration test_kem_live and test_kdf_otp_live green in both CI-replay legs."
    - "./dev test unit: 45/45 CTest entries (298 cmocka cases) on gcc+OpenSSL, --clang, --wolfssl and --asan, no warnings (2026-12-05, after the round-3 review)."
  notes: "Done in the working tree, uncommitted. New files to `git add`: c/src/cmd_io.c, c/src/cmd_io.h, c/src/hpke_cmd.c, c/src/hpke_cmd.h, c/src/xwing_cmd.c, c/src/xwing_cmd.h, c/src/kdf_cmd.c, c/src/kdf_cmd.h, conformance/hpke-envelope.json, c/tests/unit/test_hpke_envelope.c, test_hpke_tool.c, test_xwing_tool.c, test_kdf_tool.c."
reopened: []
cancelled: null
---

**Goal:** HPKE, X-Wing and the KDF are usable from the command line, with secrets never on argv or in an existing file and the sealed message in one ASCII envelope that other implementations read the same way.

**Notes:** PROPOSED step (workplan/T2-proposal) - not in todo/ until the
decomposition is approved (REQUIREMENTS-MANAGEMENT.md section 5.3) and the
REQs it implements are approved. Done in the working tree, uncommitted. New files to `git add`: c/src/cmd_io.c, c/src/cmd_io.h, c/src/hpke_cmd.c, c/src/hpke_cmd.h, c/src/xwing_cmd.c, c/src/xwing_cmd.h, c/src/kdf_cmd.c, c/src/kdf_cmd.h, conformance/hpke-envelope.json, c/tests/unit/test_hpke_envelope.c, test_hpke_tool.c, test_xwing_tool.c, test_kdf_tool.c.

**Definition of done**
- [x] unit tests and the envelope vectors; live round trips and independent interop
- [ ] committed with the [STEP-T2-060] prefix; evidence.commits filled
