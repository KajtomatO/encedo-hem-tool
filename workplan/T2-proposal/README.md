# T2 proposal - hem-tool 2.0.0 on SDK 2.0.0-rc1 (index)

Status: PROPOSAL, 2026-12-05. Nothing in this folder is approved. The code
is committed on `development` (9ce53d6 ... 021cd2a), CI is green including
the live job, and c-v2.0.0-rc1 is published as a pre-release (STEP-T2-130).
Claude never approves a requirement (REQUIREMENTS-MANAGEMENT.md section 1).

## What is here

| file | what it is |
|---|---|
| DECISIONS-TO-CONFIRM.md | your decisions (1)-(7) of 2026-12-05 as recorded (with your answers to (6), the disk0 default, and (7), the release waiting for `live`), then the defaults Claude took (items 1-47), the findings that need a decision (48-51), the release-gate rules from the doc check (52-55, answered) and the disk0 fallback question (56) |
| IMPACT-ANALYSIS.md | the section 6.2 report: the 24 approved REQs whose text changes, the ARCHITECTURE sections 1/3/4/5/7 edits, exit-codes.json, the affected set, the proposed needs-reverify cells, how it is applied |
| revised/ | the proposed texts of those 24 REQs (each at `status: draft`) and BACKLOG item 9 - they go into requirements/ only after approval |
| STEPS.md, steps/ | the T2 decomposition: STEP-T2-010 ... 140 (the last two are rc1 and the gate) and how the working tree splits into commits |
| TAG-c-v2.0.0-rc1.txt | the annotated-tag / release text for the first rc |
| coverage-check.txt | `python3 scripts/trace_gen.py` (read-only) on the current tree: no broken anchors, no orphan tags |
| anchors-needed.txt, docs-changed.txt | the ARCHITECTURE anchors the REQs use (unchanged) and every doc edit drafted ahead of approval |

The new REQs (REQ-TOOL-031 ... 067, REQ-PKG-005) are already in
`requirements/` at `status: draft` - new, independent REQs are allowed
there (section 6.1).

## What to approve, in this order

1. **DECISIONS-TO-CONFIRM.md** - confirm or change each default (items
   1-47). Findings 48-51 are resolved. Items 52-56 and decisions (6) /
   (7) are answered (2026-12-05: Linux smoke test, an extra rc on the
   final SDK, "Make release wait", "Refer default in encedo-manager",
   the 4 GiB fallback) and implemented. A changed default means rework in
   the step the item names, before anything below.
2. **IMPACT-ANALYSIS.md** (possibly trimmed) - the section 6.2 approval.
   It covers the revised REQ texts AND the drafted ARCHITECTURE / docs /
   exit-codes.json edits: none of those may be committed before this.
3. **The REQs** - after step 2 the 24 revised texts are in requirements/
   at `draft`; approve them and the 38 new drafts (draft -> approved is
   yours only).
4. **The decomposition** (STEPS.md, steps/) - section 5.3.

## What happens on approval

- Claude applies section 6.2 step 5 (IMPACT-ANALYSIS.md section 7): the
  revised texts into requirements/, the needs-reverify cells, STAMP /
  TOTALS_NOTE / OPEN_CRITERIA in scripts/trace_cfg.py; the steps into
  workplan/todo/; `python3 scripts/trace_gen.py requirements/TRACE.md`.
- You commit, by the groups in STEPS.md "Commits" (new files to `git add`
  are in each step's notes; `git add` the moved
  c/tests/physical/test_cert_install_live.c again). Claude never commits
  or pushes without your word.
- STEP-T2-130 (rc1): CI green on `development` plus a dispatched `live`
  run; your annotated `c-v2.0.0-rc1` with TAG-c-v2.0.0-rc1.txt; `live`
  green on the tag; the Linux asset smoke-tested against a virtual HEM.
  From the next tag on, C release runs `live` itself and publishes only
  after both legs passed (decision (7)); a red leg means no release and
  the next rc.
- STEP-T2-140 (gate): the SDK's final v2.0.0 pinned, `live` green on it,
  an rc on that pin (item 53, confirmed), the attended run on a physical
  firmware 1.3.x device, the docs checklist, TRACE; then `development` ->
  `main` and your `c-v2.0.0`. hem-tool 1.3.0 stays the release for
  firmware 1.2.2 devices.
