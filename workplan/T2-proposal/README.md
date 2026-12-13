# T2 proposal - hem-tool 2.0.0 on SDK 2.0.0 (index)

Status (2026-12-13): the decisions are answered and the impact analysis
is approved and applied (uncommitted); the REQ approvals and the
decomposition are open. Written 2026-12-05 as a proposal on SDK
2.0.0-rc1; the code of then is committed on `development` (9ce53d6 ...
021cd2a, c550433), CI was green including the live job, and
c-v2.0.0-rc1 is published as a pre-release (STEP-T2-130). Since
2026-12-13 the working tree pins the SDK's final 2.0.0 (STEP-T2-140).
Claude never approves a requirement (REQUIREMENTS-MANAGEMENT.md
section 1).

## What is here

| file | what it is |
|---|---|
| DECISIONS-TO-CONFIRM.md | your decisions (1)-(7) of 2026-12-05 as recorded (with your answers to (6), the disk0 default, and (7), the release waiting for `live`), then the defaults Claude took (items 1-47, answered 2026-12-13: items 1 and 16 changed, the rest accepted), the findings that needed a decision (48-51), the release-gate rules from the doc check (52-55, answered) and the disk0 fallback question (56, answered) |
| IMPACT-ANALYSIS.md | the section 6.2 report: the 24 approved REQs whose text changes, the ARCHITECTURE sections 1/3/4/5/7 edits, exit-codes.json, the affected set, the needs-reverify cells, how it is applied - approved 2026-12-13 and applied |
| STEPS.md, steps/ | the T2 decomposition: STEP-T2-010 ... 140 (the last two are rc1 and the gate) and how the working tree splits into commits |
| TAG-c-v2.0.0-rc1.txt | the annotated-tag / release text of the first rc (published) |
| coverage-check.txt | `python3 scripts/trace_gen.py` (read-only) on the tree of 2026-12-05: no broken anchors, no orphan tags |
| anchors-needed.txt, docs-changed.txt | the ARCHITECTURE anchors the REQs use (unchanged) and every doc edit drafted ahead of approval (the pass of 2026-12-05) |

The folder `revised/` (the proposed texts of the 24 REQs and of BACKLOG
item 9) is gone: on the approval of 2026-12-13 its texts replaced their
files in `requirements/`, at `status: draft`. They are in git history at
c550433.

## The approval order and where it stands

1. **DECISIONS-TO-CONFIRM.md - answered 2026-12-13.** Item 1 (the
   45-line top-help cap): "I do not see a need  to reducue it so, it can
   be bigger." - the cap and its compactions are dropped. Item 16 (an
   empty passphrase): "allow """ - it is sent. "Rest is accepted." Both
   changes are applied in the working tree (uncommitted); the two OPEN
   criteria (REQ-TOOL-008 DER default, REQ-TOOL-021 next step naming
   tls-recover) are decided. Items 52-56 and decisions (6) / (7) were
   answered on 2026-12-05.
2. **IMPACT-ANALYSIS.md - approved 2026-12-13 ("IMPACT-ANALYSIS.md is
   acepted") and applied:** the 24 revised texts are in requirements/ at
   `draft`, `revised/` is removed, `scripts/trace_cfg.py` carries the
   REVERIFY cells. The TRACE regeneration is the lead's.
3. **The REQs - open.** 65 REQs are at `status: draft`: the 24 revised
   texts, the 38 new ones of 2026-12-05 (REQ-TOOL-031 ... 067,
   REQ-PKG-005), REQ-TOOL-068 (the URL scheme message, new
   2026-12-13) and REQ-TOOL-024 rev 11 / REQ-TOOL-025 rev 7 (the
   45-line cap wording, IMPACT-ANALYSIS.md section 8, approved and
   applied 2026-12-13). Several were revised again on 2026-12-13 (dated notes in
   each). Draft -> approved is yours only.
4. **The decomposition (STEPS.md, steps/) - open** (section 5.3). No step
   file enters `workplan/todo/` before it is approved.

## What happens next

The plan of 2026-12-13: this round of work (the `dev` rework, the URL
scheme message, the empty passphrase, the help without a cap, the SDK's
final 2.0.0 pinned, hem-playground c740331), then **c-v2.0.0-rc2** - the
rc on the SDK's final 2.0.0 that the final tag needs (DECISIONS item 53)
- then your manual tests (init / wipe / the phone ...), then the release.

- You commit, by the groups in STEPS.md "Commits" (new files to `git add`
  are in each step's notes; REQ-TOOL-068 is new). Claude never commits
  or pushes without your word.
- **c-v2.0.0-rc2**: CI green on `development` plus a dispatched `live`
  run on the final pin; your annotated `c-v2.0.0-rc2`; C release runs
  `live` on the tag itself and publishes the pre-release only after both
  legs passed (decision (7)); the Linux asset smoke-tested against a
  virtual HEM. A red leg means no pre-release and the next rc.
- **STEP-T2-140 (gate)**: the SDK's final v2.0.0 pinned (done in the
  tree), `live` green on it, the rc on that pin (rc2), the attended run on
  a physical firmware 1.3.x device, the docs checklist, TRACE; then
  `development` -> `main` and your `c-v2.0.0`. hem-tool 1.3.0 stays the
  release for firmware 1.2.2 devices.
