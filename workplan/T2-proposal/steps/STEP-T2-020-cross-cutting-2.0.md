---
id: STEP-T2-020
title: "Cross-cutting 2.0 rules - hem-tool 2.0.0, the firmware gate (exit 15), the device-state exit 16, a device 400 stays 1, secret outputs, inapplicable options, BYTES values, help families and per-command exit rows, exit-codes.json and byte-values.json with their gates"
milestone: T2
implementation: c
implements: ["REQ-TOOL-019", "REQ-TOOL-020", "REQ-TOOL-030", "REQ-TOOL-031", "REQ-TOOL-032", "REQ-TOOL-037", "REQ-TOOL-038", "REQ-TOOL-039", "REQ-TOOL-040", "REQ-TOOL-068"]
traces:
  architecture: ["ARCHITECTURE.md#3-the-cli", "ARCHITECTURE.md#2-specification-and-conformance"]
depends_on: ["STEP-T2-010"]
evidence:
  commits: []   # empty until the user commits ([STEP-T2-020] prefix)
  tests: 
    - "2026-12-05 (foundation stage): 27/27 on gcc, clang, wolfSSL, ASan (+test_bytes_arg, test_secret_out, arg_exit); conformance_sync negative runs (an extra code, an extra common code, a deleted command, a changed vector) all fail the gate."
    - "2026-12-05 (review round): test_tool_order.c (9 cases) - the gate order, zero requests for local refusals with check_firmware set, 1.2.2 -> 15 after one GET, --mobile one push naming the scope set; check_tool_startup.cmake http:// refusals and local refusals with no connect; a logging fake server saw zero requests for every local refusal."
    - "verifies: REQ-TOOL-030/031/032/037/038/039/040 tags in check_conformance_sync.cmake, check_arg_exit.cmake, test_bytes_arg.c, test_secret_out.c, test_tool_order.c, test_registry.c and the command tests."
    - "./dev test unit: 45/45 CTest entries (298 cmocka cases) on gcc+OpenSSL, --clang, --wolfssl and --asan, no warnings (2026-12-05, after the round-3 review)."
    - "2026-12-13 (REQ-TOOL-068, new): test_registry `test_url_scheme` (every refused input and its exact `give` line, 80 columns after the two echo lines) and `test_https_only_commands`; check_tool_startup.cmake: `--url` / `EHEM_URL` without a scheme, ftp://, a misspelt `http:/`, no host, upper-case schemes on the real binary; ./dev test unit 45/45 on gcc+OpenSSL, --clang, --wolfssl and --asan (2026-12-13, the working tree on the SDK's final v2.0.0). By hand on the local playground: `--url test.localhost status` exit 2, no socket opened (strace)."
  notes: "Done in the working tree, uncommitted (scratchpad impl-notes.md 'foundation' and 'review round'). New files to `git add`: c/src/secret_out.c, c/src/secret_out.h, c/src/bytes_arg.c, c/src/bytes_arg.h, conformance/byte-values.json, c/tests/unit/test_secret_out.c, c/tests/unit/test_bytes_arg.c, c/tests/unit/check_arg_exit.cmake, c/tests/unit/test_tool_order.c. Modified: conformance/exit-codes.json, conformance/README.md, c/tests/unit/check_conformance_sync.cmake, c/src/tool_auth.{c,h}, c/src/registry.{c,h}, c/src/main.c."
reopened: []
cancelled: null
---

**Goal:** Every command shares the 2.0 rules: firmware below 1.3.0 is exit 15 after one request, a device state refusal is exit 16, a device 400 stays 1 and exit 2 means nothing was sent; secret outputs never land in an existing file; an option a command does not take is refused; BYTES values decode one way; the help lists families and each page its own exit codes; conformance/exit-codes.json and byte-values.json pin it and the gates compare.

**Notes:** PROPOSED step (workplan/T2-proposal) - not in todo/ until the
decomposition is approved (REQUIREMENTS-MANAGEMENT.md section 5.3) and the
REQs it implements are approved. Done in the working tree, uncommitted (scratchpad impl-notes.md 'foundation' and 'review round'). New files to `git add`: c/src/secret_out.c, c/src/secret_out.h, c/src/bytes_arg.c, c/src/bytes_arg.h, conformance/byte-values.json, c/tests/unit/test_secret_out.c, c/tests/unit/test_bytes_arg.c, c/tests/unit/check_arg_exit.cmake, c/tests/unit/test_tool_order.c. Modified: conformance/exit-codes.json, conformance/README.md, c/tests/unit/check_conformance_sync.cmake, c/src/tool_auth.{c,h}, c/src/registry.{c,h}, c/src/main.c.


**Update 2026-12-13 (the user's request "If passed '--url' does not have "https" or "http", print to user information that one of them is required"):** the URL scheme check, REQ-TOOL-068 (new, draft) - `hem_tool_check_url` in registry.c, one table (`URL_RULES`) for the message and for the http:// refusal of the key and crypto commands (`crypto_url_ok` in main.c now reads it). The top-page changes of the same day are under STEP-T2-090. New file to `git add`: requirements/REQ-TOOL-068-url-scheme.md.
**Definition of done**
- [x] exit 15 / 16 constants, one each, in tool_auth.h and in exit-codes.json (conformance_sync)
- [x] every local refusal sends zero requests (test_tool_order, arg_exit, the fake-server check)
- [x] secret outputs: new 0600 file, existing path / dangling symlink refused, wiped buffers (test_secret_out)
- [x] byte-values.json rows == test_bytes_arg.c (conformance_sync)
- [ ] committed with the [STEP-T2-020] prefix; evidence.commits filled
