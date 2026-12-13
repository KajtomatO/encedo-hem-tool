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
  notes: "Chore (implements: [] - the release candidate; it records REQ-PKG-003 evidence). Done 2026-12-05 except the REQ-PKG-003 record. Tag text: workplan/T2-proposal/TAG-c-v2.0.0-rc1.txt. Per decision (1) of 2026-12-05 an rc may be proven on the virtual HEM only. Tagging and pushing are the user's."
reopened: []
cancelled: null
---

**Goal:** hem-tool 2.0.0-rc1 is published as a pre-release built in package mode against the SDK's 2.0.0-rc1 package and proven on a virtual HEM.

**Notes:** PROPOSED step (workplan/T2-proposal) - not in todo/ until the
decomposition is approved (REQUIREMENTS-MANAGEMENT.md section 5.3) and the
REQs it implements are approved. Chore (implements: [] - the release candidate; it records REQ-PKG-003 evidence). Done 2026-12-05 except the REQ-PKG-003 record. Tag text: workplan/T2-proposal/TAG-c-v2.0.0-rc1.txt. Per decision (1) of 2026-12-05 an rc may be proven on the virtual HEM only. Tagging and pushing are the user's.


**Next rc:** `c-v2.0.0-rc2`, the rc on the SDK's final v2.0.0 that the final tag needs (DECISIONS item 53), is part of STEP-T2-140; this step stays the record of rc1.
**Definition of done**
- [x] C CI green on development (6 legs) and the live job (dispatch) green - run ids: push 47525713889, dispatch 47525772087 (all 8 jobs, both live legs: integration 10/10, disposable 4/4)
- [x] the user's annotated c-v2.0.0-rc1 -> pre-release with hem-tool-2.0.0-rc1-{linux,windows}-x86_64 + SHA256SUMS - C release 47526932611 (pre-release, SHA256SUMS verified on download)
- [x] the live job green on the tag - C CI 47526932548 (both legs, integration 10/10, disposable 4/4). (rc1 ran in the old shape, the release beside the live job; from the next tag on C release runs `live` itself and publishes only after it passed - REQ-PKG-003 rev 5, REQ-PKG-005 rev 4.)
- [x] the published Linux binary: --version (hem-tool 2.0.0 / sdk encedo-hem 2.0.0), status and a few commands against a virtual HEM - 2026-12-05, a fresh local playground (fw v1.3.1-sim, policy raw_ecdh_enabled,pubkey_in_search,pubkey_in_list): status, config, selftest, random 32 / 8192, keys gen of 11 types, keys list --pubkey, sign + verify (Ed25519, P-256, ML-DSA-65; tampered -> 3), the P-256 DER and Ed25519 signatures valid under host-side `cryptography`, cipher AES256-GCM round trip, cipher wrap, mac gen / verify (wrong -> 3), kdf --out (32 B, 0600), hpke seal / open (X25519, ML-KEM-768, P-256; wrong aad -> 3), xwing pub / encaps / decaps (equal ss), ecdh both ways equal, otp code, attest show, logs list, defrag check, keys rm --label-prefix; exits: removed --passphrase / unknown option / random 8193 / random --kid -> 2, wrong passphrase -> 1, http:// for an authenticated command -> 2. (The Windows asset: the release job's asserts.)
- [ ] recorded under REQ-PKG-003 (at the approval of the T2 revisions)
