---
id: STEP-T2-140
title: "T2 gate - the SDK's final v2.0.0 pinned, an attended run on a physical firmware 1.3.x device, the docs checklist, TRACE; then c-v2.0.0"
milestone: T2
implementation: c
implements: []
traces:
  architecture: ["ARCHITECTURE.md#7-milestones"]
depends_on: ["STEP-T2-130"]
evidence:
  commits: []   # empty until the user commits ([STEP-T2-140] prefix)
  tests: []
  notes: "Milestone gate (chore). Remaining; blocked on (a) the SDK's final v2.0.0 (HEM_TOOL_SDK_TAG 2.0.0, submodule and package moved, suite re-run) and (b) a physical firmware 1.3.x device - the user's unit is on 1.2.2 and the SDK's KNOWN-ISSUES says the upgrade wipes every key, paired phones included; it can share the sitting with the SDK's physical run. Attended checks that only hardware can give: exit 15 against a 1.2.x device (or the refusal seen on the way), cert-install (`./dev test physical`) and tls-recover after an init, reboot_required=yes, ext pair / login and --mobile (a phone), defrag start / config with --mobile, status FAULT lines if any. Tagging, merging and pushing are the user's."
reopened: []
cancelled: null
---

**Goal:** hem-tool 2.0.0 ships: built against the SDK's final 2.0.0 package, proven on a physical firmware 1.3.x device, documented, merged to main and tagged c-v2.0.0.

**Notes:** PROPOSED step (workplan/T2-proposal) - not in todo/ until the
decomposition is approved (REQUIREMENTS-MANAGEMENT.md section 5.3) and the
REQs it implements are approved. Milestone gate (chore). Remaining; blocked on (a) the SDK's final v2.0.0 (HEM_TOOL_SDK_TAG 2.0.0, submodule and package moved, suite re-run) and (b) a physical firmware 1.3.x device - the user's unit is on 1.2.2 and the SDK's KNOWN-ISSUES says the upgrade wipes every key, paired phones included; it can share the sitting with the SDK's physical run. Attended checks that only hardware can give: exit 15 against a 1.2.x device (or the refusal seen on the way), cert-install (`./dev test physical`) and tls-recover after an init, reboot_required=yes, ext pair / login and --mobile (a phone), defrag start / config with --mobile, status FAULT lines if any. Tagging, merging and pushing are the user's.

**Definition of done**
- [ ] pin HEM_TOOL_SDK_TAG 2.0.0 (submodule v2.0.0, package encedo-hem-2.0.0-*), suite green, a dispatched live job green on it - run id
- [ ] a c-v2.0.0-rcN built on the final pin - its release run's `live` legs green before the pre-release is published (C release waits for them; a red leg publishes nothing) - and smoke-tested as in STEP-T2-130 (the pin move changes the shipped binary; c/docs/RELEASING.md 'an rc of the same code was tested') - proposed default, DECISIONS-TO-CONFIRM item 53
- [ ] attended physical run recorded (the checks named in Notes)
- [ ] docs checklist: root README (implementations table, versions and dates, Download), c/README.md, KNOWN-ISSUES.md, c/docs/RELEASING.md 'Final release'
- [ ] ARCHITECTURE section 7 T2 gate passed; TRACE regenerated (C column: every approved REQ implemented / verified or named with its reason)
- [ ] c-v2.0.0 suggested to the user (merge development -> main, annotated tag); its release run publishes only after its `live` legs passed on the tag - run id
