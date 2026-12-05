---
id: STEP-T2-040
title: "sign, random, logs, ext and status on firmware 1.3.x - ML-DSA / --deterministic / --p1363, keyless random 1..8192, logs key with a host challenge and local verify, ext pair on one scope set, status health lines"
milestone: T2
implementation: c
implements: ["REQ-TOOL-008", "REQ-TOOL-010", "REQ-TOOL-012", "REQ-TOOL-016", "REQ-TOOL-053"]
traces:
  architecture: ["ARCHITECTURE.md#3-the-cli"]
depends_on: ["STEP-T2-020"]
evidence:
  commits: []   # empty until the user commits ([STEP-T2-040] prefix)
  tests: 
    - "2026-12-05 (core stage): new verifies tags 008, 010, 012, 016, 053; logs key vectors from the SDK's test_logger_storage.c."
    - "2026-12-05 live (local hem-playground): sign DER / --p1363 / --deterministic on every NIST curve, Ed25519 / Ed448 / Ed25519ctx, ML-DSA-44/65/87 (+ctx, HashML-DSA, ML-DSA-mu) all verified independently (python cryptography, OpenSSL 3.5.10); random 8192 one request; logs key proof valid and verified independently (Ed25519 over 'encedo-logger-key:v1:' + nonce); ext list. Hosted virtual HEM: sign / logs key the same."
    - "2026-12-05 c/tests/integration test_sign_verify_live, test_random_live, test_system_live green in both CI-replay legs (live3 notes A)."
    - "./dev test unit: 45/45 CTest entries (298 cmocka cases) on gcc+OpenSSL, --clang, --wolfssl and --asan, no warnings (2026-12-05, after the round-3 review)."
  notes: "Done in the working tree, uncommitted. New files to `git add`: c/src/osrand.c, c/src/osrand.h. Modified: sign.{c,h}, random.{c,h}, logs.{c,h}, ext_cmd.{c,h}, status_cmd.c, selftest.c, c/CMakeLists.txt (osrand, bcrypt on WIN32). Not observable on the simulator: ext pair / login (a phone), status FAULT lines - attended at STEP-T2-140. REQ-TOOL-008's default-output criterion stays OPEN (DECISIONS item 6)."
reopened: []
cancelled: null
---

**Goal:** The signing, random, audit-log, pairing and status commands use what firmware 1.3.x offers: ML-DSA and deterministic ECDSA, random without a key, a fresh challenge for the log-key proof, the pairing's scope set in one login, and status shows every health field.

**Notes:** PROPOSED step (workplan/T2-proposal) - not in todo/ until the
decomposition is approved (REQUIREMENTS-MANAGEMENT.md section 5.3) and the
REQs it implements are approved. Done in the working tree, uncommitted. New files to `git add`: c/src/osrand.c, c/src/osrand.h. Modified: sign.{c,h}, random.{c,h}, logs.{c,h}, ext_cmd.{c,h}, status_cmd.c, selftest.c, c/CMakeLists.txt (osrand, bcrypt on WIN32). Not observable on the simulator: ext pair / login (a phone), status FAULT lines - attended at STEP-T2-140. REQ-TOOL-008's default-output criterion stays OPEN (DECISIONS item 6).

**Definition of done**
- [x] unit tests for each REQ (SDK reply shapes); live sign / logs key verified independently
- [ ] the user's decision on the ECDSA default output (REQ-TOOL-008 OPEN)
- [ ] committed with the [STEP-T2-040] prefix; evidence.commits filled
