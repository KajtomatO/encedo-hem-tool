---
id: STEP-T2-100
title: "New commands cipher encrypt|decrypt|wrap|unwrap (with the hem-tool-cipher-v1 envelope and its vectors), attest show|token and keys import"
milestone: T2
implementation: c
implements: ["REQ-TOOL-059", "REQ-TOOL-060", "REQ-TOOL-061", "REQ-TOOL-062", "REQ-TOOL-063", "REQ-TOOL-064", "REQ-TOOL-065", "REQ-TOOL-066"]
traces:
  architecture: ["ARCHITECTURE.md#3-the-cli", "ARCHITECTURE.md#2-specification-and-conformance"]
depends_on: ["STEP-T2-090"]
evidence:
  commits: []   # empty until the user commits ([STEP-T2-100] prefix)
  tests: 
    - "2026-12-05 (round-3 ops2 stage): 43/43, 294 cases on four builds - test_cipher_envelope (3, reads conformance/cipher-envelope.json), test_cipher_tool (11), test_attest_tool (6), test_keys_import (3); 47 registry commands == 47 exit-codes.json entries."
    - "2026-12-05 live3 C (hosted virtual HEM, 93 + 78 runs, 61 host-side matches, 0 mismatch): cipher envelopes decrypt on the host and host ciphertexts on the device for all 7 algs; wrap / unwrap against a separate RFC 3394 implementation; attest show / token checked on the host (genuine token, x509 fields, ES256, PoP); keys import KID = SHA-1(pub)[:16], reuse with ecdh / cipher."
    - "2026-12-05 c/tests/integration test_cipher_live, test_attest_live, test_keys_live green in both CI-replay legs."
    - "./dev test unit: 45/45 CTest entries (298 cmocka cases) on gcc+OpenSSL, --clang, --wolfssl and --asan, no warnings (2026-12-05, after the round-3 review)."
  notes: "Done in the working tree, uncommitted. New files to `git add`: c/src/cipher_cmd.c, c/src/cipher_cmd.h, c/src/attest_cmd.c, c/src/attest_cmd.h, c/src/keys_import.c, conformance/cipher-envelope.json, c/tests/unit/test_cipher_envelope.c, test_cipher_tool.c, test_attest_tool.c, test_keys_import.c. REQ-TOOL-066 has no integration `verifies:` tag (its live case is inside test_keys_live) - add one if wanted."
reopened: []
cancelled: null
---

**Goal:** Every operation the SDK binds is reachable from the command line: symmetric encryption and key wrapping, the attestation material, and public-key import.

**Notes:** PROPOSED step (workplan/T2-proposal) - not in todo/ until the
decomposition is approved (REQUIREMENTS-MANAGEMENT.md section 5.3) and the
REQs it implements are approved. Done in the working tree, uncommitted. New files to `git add`: c/src/cipher_cmd.c, c/src/cipher_cmd.h, c/src/attest_cmd.c, c/src/attest_cmd.h, c/src/keys_import.c, conformance/cipher-envelope.json, c/tests/unit/test_cipher_envelope.c, test_cipher_tool.c, test_attest_tool.c, test_keys_import.c. REQ-TOOL-066 has no integration `verifies:` tag (its live case is inside test_keys_live) - add one if wanted.

**Definition of done**
- [x] unit, vectors and live host-side checks
- [ ] committed with the [STEP-T2-100] prefix; evidence.commits filled
