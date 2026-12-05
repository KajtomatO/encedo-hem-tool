---
id: STEP-T2-130
title: "c-v2.0.0-rc1 - CI green on development including a live-job dispatch, the user's annotated tag, the pre-release with both archives and SHA256SUMS, the published binaries smoke-tested against a virtual HEM"
milestone: T2
implementation: c
implements: []
traces:
  architecture: ["ARCHITECTURE.md#7-milestones"]
depends_on: ["STEP-T2-120"]
evidence:
  commits: []   # empty until the user commits ([STEP-T2-130] prefix)
  tests: []
  notes: "Chore (implements: [] - the release candidate; it records REQ-PKG-003 evidence). Remaining. Tag text: workplan/T2-proposal/TAG-c-v2.0.0-rc1.txt. Per decision (1) of 2026-12-05 an rc may be proven on the virtual HEM only. Tagging and pushing are the user's."
reopened: []
cancelled: null
---

**Goal:** hem-tool 2.0.0-rc1 is published as a pre-release built in package mode against the SDK's 2.0.0-rc1 package and proven on a virtual HEM.

**Notes:** PROPOSED step (workplan/T2-proposal) - not in todo/ until the
decomposition is approved (REQUIREMENTS-MANAGEMENT.md section 5.3) and the
REQs it implements are approved. Chore (implements: [] - the release candidate; it records REQ-PKG-003 evidence). Remaining. Tag text: workplan/T2-proposal/TAG-c-v2.0.0-rc1.txt. Per decision (1) of 2026-12-05 an rc may be proven on the virtual HEM only. Tagging and pushing are the user's.

**Definition of done**
- [ ] C CI green on development (6 legs) and the live job (dispatch) green - run ids
- [ ] the user's annotated c-v2.0.0-rc1 -> pre-release with hem-tool-2.0.0-rc1-{linux,windows}-x86_64 + SHA256SUMS
- [ ] the live job green on the tag - run id (c-release does not wait for it; if it fails, delete the pre-release and fix in the next rc)
- [ ] the published Linux binary: --version (hem-tool 2.0.0 / sdk encedo-hem 2.0.0), status and a few commands against a virtual HEM (the Windows asset: the release job's asserts; a hand run by the user is not a gate condition)
- [ ] recorded under REQ-PKG-003
