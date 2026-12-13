# T2 decomposition (PROPOSED) - hem-tool 2.0.0 on encedo-hem-c-api 2.0.0

Status: PROPOSAL, 2026-12-05 - not approved (still open on 2026-12-13,
after the user answered DECISIONS-TO-CONFIRM.md and approved
IMPACT-ANALYSIS.md). Per REQUIREMENTS-MANAGEMENT.md
section 5.3 the human approves the decomposition before the steps are
created in `workplan/todo/`; the draft step files are in `steps/` (from
workplan/TEMPLATE.md; `evidence.commits` empty, `evidence.tests` from the
session's run notes). They live outside `workplan/{todo,doing,done}`, so
trace_gen.py does not read them yet.

Milestone T2 = hem-tool 2.0.0 for firmware 1.3.x devices (user decisions
(1)-(6) of 2026-12-05, quoted in DECISIONS-TO-CONFIRM.md). The rc tags
c-v2.0.0-rcN go on the SDK's 2.0.0-rcN and may be proven on the virtual HEM
only; the final c-v2.0.0 needs the SDK's final v2.0.0 pinned AND an attended
run on a physical firmware 1.3.x device. hem-tool 1.3.0 stays the release
for firmware 1.2.2 devices (no maintenance branch). Since 2026-12-13 the
working tree pins the SDK's final v2.0.0; c-v2.0.0-rc2 on it is next
(STEP-T2-140), then the user's manual tests, then the release. The work
of 2026-12-13 (the user's answers and requests) is recorded in steps 010,
020, 080, 090, 110 and 140, each as a dated update.

Ids are REQ ids without the `REQ-` prefix (TOOL-0nn, PKG-00n). Size: S / M /
L relative effort. "Done in the working tree" = implemented and tested in
the uncommitted tree (unit 45/45 CTest, 298 cmocka cases on gcc+OpenSSL,
clang, wolfSSL, ASan; the live CI-job replay green on both policy legs) -
the step goes to `done/` only after the REQs it implements are approved and
the user commits it with its `[STEP-T2-nnn]` prefix.

| id | title | implementation | implements | depends_on | size | status |
|---|---|---|---|---|---|---|
| STEP-T2-010 | SDK 2.0.0-rc1 port: split pin, rc guard, compile breaks, restart rule, 1.3.x certificate paths, tls-recover format wait (pin moved to the final v2.0.0, 2026-12-13) | c | PKG-001, PKG-003, TOOL-003, TOOL-015, TOOL-023 | - | L | done in the working tree (uncommitted) |
| STEP-T2-020 | Cross-cutting 2.0 rules: 2.0.0, exit 15/16, 400 stays 1, secret outputs, inapplicable options, BYTES, help families, exit rows, vectors + gates; the URL scheme check (2026-12-13) | c | TOOL-019, TOOL-020, TOOL-030, TOOL-031, TOOL-032, TOOL-037, TOOL-038, TOOL-039, TOOL-040, TOOL-068 | 010 | L | done in the working tree (uncommitted) |
| STEP-T2-030 | keys on firmware 1.3.x: classifier by type/descr, gen modes/SHA1, rm/update one acquisition, keys types 24 rows | c | TOOL-004, TOOL-005, TOOL-006, TOOL-007, TOOL-009, TOOL-011, TOOL-027, TOOL-033, TOOL-036 | 020 | M | done in the working tree (uncommitted) |
| STEP-T2-040 | sign / random / logs / ext / status on firmware 1.3.x | c | TOOL-008, TOOL-010, TOOL-012, TOOL-016, TOOL-053 | 020 | M | done in the working tree (uncommitted) |
| STEP-T2-050 | init-device / init-wizard / wipe-device / reboot on firmware 1.3.x (--policy, --factory, sectors, PEM CSR) | c | TOOL-014, TOOL-021, TOOL-022, TOOL-028, TOOL-034, TOOL-035 | 020 | L | done in the working tree (uncommitted) |
| STEP-T2-060 | New: hpke, xwing, kdf (+ hpke-envelope.json) | c | TOOL-041, TOOL-042, TOOL-043, TOOL-044, TOOL-045, TOOL-046, TOOL-047 | 020 | L | done in the working tree (uncommitted) |
| STEP-T2-070 | New: otp, defrag, config | c | TOOL-048, TOOL-049, TOOL-050, TOOL-051, TOOL-052, TOOL-054 | 020 | M | done in the working tree (uncommitted) |
| STEP-T2-080 | Removed flags (--passphrase, --master-words, --master-secret-hex) + hidden prompt (an empty answer sent, 2026-12-13) | c | TOOL-003, TOOL-004, TOOL-006, TOOL-007, TOOL-018, TOOL-020, TOOL-021, TOOL-028, TOOL-039, TOOL-067 | 020, 050 | M | done in the working tree (uncommitted) |
| STEP-T2-090 | New: verify, ecdh, mac; the top page (45-line compactions until the cap was dropped, 2026-12-13) | c | TOOL-019, TOOL-020, TOOL-055, TOOL-056, TOOL-057, TOOL-058 | 080 | M | done in the working tree (uncommitted) |
| STEP-T2-100 | New: cipher (incl. wrap/unwrap, cipher-envelope.json), attest, keys import | c | TOOL-059, TOOL-060, TOOL-061, TOOL-062, TOOL-063, TOOL-064, TOOL-065, TOOL-066 | 090 | L | done in the working tree (uncommitted) |
| STEP-T2-110 | Live suite, disposable/physical labels, ./dev playground, CI live job (reusable c-live.yml: C CI on dispatch, C release on c-v* tags before the release) | c | PKG-004, PKG-005, TOOL-014 | 060, 070, 100 | L | done in the working tree (uncommitted); restructured 2026-12-05 (release waits for live); c/dev reworked and the playground pin c740331, 2026-12-13; remaining: first dispatch of the reusable shape |
| STEP-T2-120 | Docs and process (chore): ARCHITECTURE, READMEs, RELEASING, KNOWN-ISSUES, BACKLOG; approved texts applied; REVERIFY; TRACE | c | [] (chore) | 110 | M | in part done in the working tree: the impact analysis approved and applied 2026-12-13 (texts in requirements/, REVERIFY), docs updated; remaining: TRACE, commit |
| STEP-T2-130 | c-v2.0.0-rc1 (chore): CI + live dispatch green, user's tag, pre-release, smoke on a virtual HEM | c | [] (chore) | 120 | S | done 2026-12-05 except the REQ-PKG-003 record; rc2 follows in 140 |
| STEP-T2-140 | T2 gate: SDK final v2.0.0 pinned, c-v2.0.0-rc2 on it, attended physical firmware 1.3.x run, docs checklist, TRACE; then c-v2.0.0 | c | [] (chore) | 130 | M | remaining: the final pin done in the working tree 2026-12-13 (live green in a local replay); next c-v2.0.0-rc2, then the attended run |

The last row is the milestone gate.

## Coverage

- Every new draft REQ is implemented by at least one step:
  REQ-TOOL-031/032/037/038/039/040 (020), 033/036 (030), 053 (040), 034/035
  (050), 041-047 (060), 048-052/054 (070), 067 (080), 055-058 (090),
  059-066 (100), REQ-PKG-005 (110); REQ-TOOL-068 (020, added 2026-12-13).
- Every approved REQ in the section 6.2 report (IMPACT-ANALYSIS.md) is
  re-verified by at least one step: PKG-001/003 and TOOL-003/015/023 (010),
  TOOL-019/020/030 (020; REQ-TOOL-030's text is unchanged, its vectors
  change), TOOL-004/005/006/007/
  009/011/027 (030), TOOL-008/010/012/016 (040), TOOL-014/021/022/028 (050),
  TOOL-018 and the credential wording of 003/004/006/007/021/028 (080),
  PKG-004 (110).

## Commits

Update 2026-12-13: the work of 2026-12-05 was committed on `development`
with the user's grant, by theme rather than by step (9ce53d6, e7e98fe,
805b4e4, e21cb20, 021cd2a, 5ed88d8, b221400, c550433), so the step
prefixes below can no longer be used for it; `evidence.commits` will name
those commits. The round of 2026-12-13 is uncommitted (new file:
requirements/REQ-TOOL-068-url-scheme.md; the deleted
workplan/T2-proposal/revised/ is staged). The plan as written on
2026-12-05:

The work is one uncommitted working tree. Several files carry more than
one step's work (c/src/main.c, c/src/registry.c, c/src/tool_auth.c,
conformance/exit-codes.json, c/tests/unit/CMakeLists.txt,
c/tests/unit/check_conformance_sync.cmake), so a commit per step needs
`git add -p` or the steps committed together in one commit per group:
(010), (020-050), (060-070), (080-100), (110), (120). No group that
contains conformance/exit-codes.json (020-050) or the docs drafted
ahead of approval (ARCHITECTURE.md, README.md, c/README.md,
c/docs/RELEASING.md, KNOWN-ISSUES.md, BACKLOG.md, conformance/) is
committed before IMPACT-ANALYSIS.md is approved and the revised REQ
texts are applied (IMPACT-ANALYSIS.md section 1 item 4): until then the
approved REQ-TOOL-010 and REQ-TOOL-016 rev 7 disagree with the changed
JSON. (Both conditions are met since 2026-12-13.) The new files each
step adds are listed in its `evidence.notes` ("New files to `git add`").
Already staged: the `git mv` c/tests/disruptive/test_cert_install_live.c
-> c/tests/physical/ and the deleted c/tests/disruptive/CMakeLists.txt; the
moved file has later unstaged edits (`git add` it again). Nothing was
committed, pushed or tagged.
