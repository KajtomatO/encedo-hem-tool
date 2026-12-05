---
id: STEP-T2-030
title: "keys on firmware 1.3.x - the protected-key classifier by type and descr, keys list --pubkey, keys pub notes, keys gen modes / SHA1 / local limits, keys rm and keys update with one acquisition, update per field, keys types with 24 rows"
milestone: T2
implementation: c
implements: ["REQ-TOOL-004", "REQ-TOOL-005", "REQ-TOOL-006", "REQ-TOOL-007", "REQ-TOOL-009", "REQ-TOOL-011", "REQ-TOOL-027", "REQ-TOOL-033", "REQ-TOOL-036"]
traces:
  architecture: ["ARCHITECTURE.md#3-the-cli"]
depends_on: ["STEP-T2-020"]
evidence:
  commits: []   # empty until the user commits ([STEP-T2-030] prefix)
  tests: 
    - "2026-12-05 (core stage): 27/27, 183 cases on four builds; new verifies tags 005, 009, 011, 027, 033, 036; test_keys REQ-005 rev 3 case (ATT,PKEY,GENERIC_DER / CERT,GENERIC_DER / EXTAID: list 3 [PROTECTED], rm --all --yes exactly 2 DELETEs)."
    - "2026-12-05 live (local hem-playground, policy none and 0x7): keys gen 51 / 50 type x mode combinations exit 0, SECP256K1/AES256 --mode HPKE -> 1 with the 400 line; keys list --pubkey with and without pubkey_in_list (the policy note); keys pub of every family; c/tests/integration test_keys_live and test_keys_rm_live green in both CI-replay legs."
    - "./dev test unit: 45/45 CTest entries (298 cmocka cases) on gcc+OpenSSL, --clang, --wolfssl and --asan, no warnings (2026-12-05, after the round-3 review)."
  notes: "Done in the working tree, uncommitted. New files to `git add`: c/tests/unit/scope_claim.h. Modified: c/src/keys.{c,h}, c/src/keytypes.{c,h}, c/tests/unit/test_keys*.c, test_keytypes.c, test_tool_m7.c. Open finding (DECISIONS item 48): keys types hints still name SDK functions for ecdh / cipher / mac."
reopened: []
cancelled: null
---

**Goal:** The keys family behaves as the firmware 1.3.x device does: system records and pairings are protected by what the device says they are, keys gen offers every mode and type, keys update changes one field at a time, and a command that needs two scopes asks once.

**Notes:** PROPOSED step (workplan/T2-proposal) - not in todo/ until the
decomposition is approved (REQUIREMENTS-MANAGEMENT.md section 5.3) and the
REQs it implements are approved. Done in the working tree, uncommitted. New files to `git add`: c/tests/unit/scope_claim.h. Modified: c/src/keys.{c,h}, c/src/keytypes.{c,h}, c/tests/unit/test_keys*.c, test_keytypes.c, test_tool_m7.c. Open finding (DECISIONS item 48): keys types hints still name SDK functions for ecdh / cipher / mac.

**Definition of done**
- [x] classifier by type / descr / legacy label (test_keys)
- [x] one acquisition for keys rm / keys update (scope claim decoded in the unit tests)
- [x] keys types: 24 rows, raw sizes, modes (test_keytypes)
- [ ] keys types hints name the 2.0 commands (DECISIONS item 48) - or the item is declined
- [ ] committed with the [STEP-T2-030] prefix; evidence.commits filled
