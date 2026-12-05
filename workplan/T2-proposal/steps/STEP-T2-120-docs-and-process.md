---
id: STEP-T2-120
title: "Docs and process for 2.0.0 - ARCHITECTURE sections 1/3/4/5 and the T2 entry of section 7, README, c/README, RELEASING (two-tier gate, the label pin), KNOWN-ISSUES, BACKLOG item 9, conformance/README, the approved REQ texts applied, trace_cfg and TRACE"
milestone: T2
implementation: c
implements: []
traces:
  architecture: ["ARCHITECTURE.md#7-milestones", "ARCHITECTURE.md#2-specification-and-conformance"]
depends_on: ["STEP-T2-110"]
evidence:
  commits: []   # empty until the user commits ([STEP-T2-120] prefix)
  tests: []
  notes: "Chore (implements: [] - documentation and process). Remaining. Depends on the human's approval of IMPACT-ANALYSIS.md and of the draft REQs; then section 6.2 step 5 (the proposed texts into requirements/, REVERIFY in trace_cfg.py), the docs edits, and `python3 scripts/trace_gen.py requirements/TRACE.md`. The docs task of 2026-12-05 may already have drafted the doc edits."
reopened: []
cancelled: null
---

**Goal:** The repository describes hem-tool 2.0.0: the decisions of 2026-12-05, the 2.0 command set and exit codes, the testing policy with the live job, the pin split, the T2 milestone, the release rules (rc on the virtual HEM, final after the final SDK and a physical run), and a TRACE matrix with the C column for the 2.0 REQs.

**Notes:** PROPOSED step (workplan/T2-proposal) - not in todo/ until the
decomposition is approved (REQUIREMENTS-MANAGEMENT.md section 5.3) and the
REQs it implements are approved. Chore (implements: [] - documentation and process). Remaining. Depends on the human's approval of IMPACT-ANALYSIS.md and of the draft REQs; then section 6.2 step 5 (the proposed texts into requirements/, REVERIFY in trace_cfg.py), the docs edits, and `python3 scripts/trace_gen.py requirements/TRACE.md`. The docs task of 2026-12-05 may already have drafted the doc edits.

**Definition of done**
- [ ] ARCHITECTURE section 7 T2 entry; sections 1/3/4/5 updated (anchors unchanged)
- [ ] README, c/README, c/docs/RELEASING.md, KNOWN-ISSUES, BACKLOG item 9, conformance/README row
- [ ] approved REQ texts applied; REVERIFY recorded; scripts/trace_cfg.py TOTALS_NOTE (line 16, still 'a pin bump to SDK 1.2.1') rewritten for 2.0; TRACE regenerated
- [ ] committed with the [STEP-T2-120] prefix; evidence.commits filled
