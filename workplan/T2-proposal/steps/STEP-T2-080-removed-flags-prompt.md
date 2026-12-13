---
id: STEP-T2-080
title: "--passphrase, --master-words and --master-secret-hex removed (exit 2 naming the replacement) and the hidden passphrase prompt"
milestone: T2
implementation: c
implements: ["REQ-TOOL-003", "REQ-TOOL-004", "REQ-TOOL-006", "REQ-TOOL-007", "REQ-TOOL-018", "REQ-TOOL-020", "REQ-TOOL-021", "REQ-TOOL-028", "REQ-TOOL-039", "REQ-TOOL-067"]
traces:
  architecture: ["ARCHITECTURE.md#3-the-cli"]
depends_on: ["STEP-T2-020", "STEP-T2-050"]
evidence:
  commits: []   # empty until the user commits ([STEP-T2-080] prefix)
  tests: 
    - "2026-12-05 (round-3 flags stage): 36/36, 254 cases on four builds - test_passphrase_prompt (4), test_init_tool +1; check_tool_startup.cmake: the removal lines, EHEM_PASSPHRASE=pw runs, the setsid no-terminal case; the review round's removed flag eaten as an option value (`--url --passphrase S status` and others) -> 2 with the value absent."
    - "2026-12-05: checked on a real pty - asked, not echoed; Windows: mingw -fsyntax-only -Werror clean (CONIN$ echo-off not executed)."
    - "./dev test unit: 45/45 CTest entries (298 cmocka cases) on gcc+OpenSSL, --clang, --wolfssl and --asan, no warnings (2026-12-05, after the round-3 review)."
    - "2026-12-13 (DECISIONS item 16 answered 'allow \"\"', REQ-TOOL-067 rev 2): test_passphrase_prompt - an empty answer gives the same token request as \"\" given directly, init-device still refuses an empty answer; test_wipe - a core caller's \"\" is sent; ./dev test unit 45/45 on gcc+OpenSSL, --clang, --wolfssl and --asan (2026-12-13, the working tree on the SDK's final v2.0.0). On the local playground: an empty answer at the prompt is sent and refused by the device (exit 1, HTTP 401)."
  notes: "Done in the working tree, uncommitted. New files to `git add`: c/tests/unit/test_passphrase_prompt.c. Modified: main.c (removed_flag_check over every argv element), tool_auth.{c,h}, prompt.c, init_cmd.{c,h}, wipe.c, recover.c, recovery.c, cert_install.{c,h}, defrag_cmd.c, ext_cmd.c, registry.c, wizard.c, conformance/exit-codes.json (common 2, cert-install 2), c/scripts/release/package.sh (README.txt), c/dev. Defaults to confirm: DECISIONS items 14-18."
reopened: []
cancelled: null
---

**Goal:** No secret is taken from the command line any more: the three flags are refused with a pointer to their replacement, and a missing passphrase is asked on the terminal, hidden, once per run.

**Notes:** PROPOSED step (workplan/T2-proposal) - not in todo/ until the
decomposition is approved (REQUIREMENTS-MANAGEMENT.md section 5.3) and the
REQs it implements are approved. Done in the working tree, uncommitted. New files to `git add`: c/tests/unit/test_passphrase_prompt.c. Modified: main.c (removed_flag_check over every argv element), tool_auth.{c,h}, prompt.c, init_cmd.{c,h}, wipe.c, recover.c, recovery.c, cert_install.{c,h}, defrag_cmd.c, ext_cmd.c, registry.c, wizard.c, conformance/exit-codes.json (common 2, cert-install 2), c/scripts/release/package.sh (README.txt), c/dev. Defaults to confirm: DECISIONS items 14-18.


**Update 2026-12-13:** the user accepted DECISIONS items 14, 15, 17 and 18 and answered item 16 "allow """: `hem_tool_login` sends an empty passphrase and the prompt keeps an empty answer, except init-device's (it becomes the device's passphrase). REQ-TOOL-067 rev 2.
**Definition of done**
- [x] the three flags exit 2 in every position, the value never echoed
- [x] the prompt on the terminal, once, wiped at exit; no terminal -> 2
- [x] the user's confirmation of the prompt's scope and timing (DECISIONS 14-15) - accepted 2026-12-13
- [x] (2026-12-13) an empty passphrase sent (DECISIONS item 16, "allow """), REQ-TOOL-067 rev 2
- [ ] committed with the [STEP-T2-080] prefix; evidence.commits filled
