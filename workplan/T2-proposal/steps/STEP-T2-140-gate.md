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
  tests:
    - "2026-12-13 (the final pin, in the working tree, uncommitted): c/sdk at v2.0.0, HEM_TOOL_SDK_TAG 2.0.0, hem-playground c740331; ./dev test unit 45/45 on gcc+OpenSSL, --clang, --wolfssl and --asan (2026-12-13, the working tree on the SDK's final v2.0.0); package mode against the published SDK 2.0.0 package with RELEASE_TAG=c-v2.0.0-rc2 - every release assert passed; the live job replayed locally on both policy legs - integration 10/10, disposable 4/4, one attempt, no skip. Not yet: a dispatched live run on GitHub."
    - "2026-12-13, physical PPA prod.ence.do (hardware rev 2.2, firmware v1.3.1, bootloader v2.0.2, cc mode off), on the committed rc2 candidate 981afbf: ./dev test it (integration label) 10/10 in 207 s, each on its first attempt, none skipped; the device's key list the same 3 protected keys before and after. Read-only commands green on it: status, config, keys list, logs list, ext list, attest show, defrag check, random 16, keys types; --url prod.ence.do (no scheme) exit 2 with no traffic; http://prod.ence.do and http://192.168.7.1 status green; keys list over http:// refused (exit 2). Not run there (the user's attended tests): init, wipe, phone pairing / --mobile, cert-install, tls-recover, reboot, defrag start."
  notes: "Milestone gate (chore). Remaining; blocked on (a) the SDK's final v2.0.0 (HEM_TOOL_SDK_TAG 2.0.0, submodule and package moved, suite re-run) and (b) a physical firmware 1.3.x device - the user's unit is on 1.2.2 and the SDK's KNOWN-ISSUES says the upgrade wipes every key, paired phones included; it can share the sitting with the SDK's physical run. Attended checks that only hardware can give: exit 15 against a 1.2.x device (or the refusal seen on the way), cert-install (`./dev test physical`) and tls-recover after an init, reboot_required=yes, ext pair / login and --mobile (a phone), defrag start / config with --mobile, status FAULT lines if any. Tagging, merging and pushing are the user's."
reopened: []
cancelled: null
---

**Goal:** hem-tool 2.0.0 ships: built against the SDK's final 2.0.0 package, proven on a physical firmware 1.3.x device, documented, merged to main and tagged c-v2.0.0.

**Notes:** PROPOSED step (workplan/T2-proposal) - not in todo/ until the
decomposition is approved (REQUIREMENTS-MANAGEMENT.md section 5.3) and the
REQs it implements are approved. Milestone gate (chore). Remaining; blocked on (a) the SDK's final v2.0.0 (HEM_TOOL_SDK_TAG 2.0.0, submodule and package moved, suite re-run) and (b) a physical firmware 1.3.x device - the user's unit is on 1.2.2 and the SDK's KNOWN-ISSUES says the upgrade wipes every key, paired phones included; it can share the sitting with the SDK's physical run. Attended checks that only hardware can give: exit 15 against a 1.2.x device (or the refusal seen on the way), cert-install (`./dev test physical`) and tls-recover after an init, reboot_required=yes, ext pair / login and --mobile (a phone), defrag start / config with --mobile, status FAULT lines if any. Tagging, merging and pushing are the user's.


**Update 2026-12-13:** (a) is resolved - the SDK published its final v2.0.0 and the working tree pins it (STEP-T2-010). The user's plan: this round of work, then c-v2.0.0-rc2 on that pin, then the user's manual tests (init / wipe / the phone ...), then the release.
**Definition of done**
- [x] pin HEM_TOOL_SDK_TAG 2.0.0 (submodule v2.0.0, package encedo-hem-2.0.0-*), suite green - done 2026-12-13, committed 8ba47bc; the live legs green on it in a local replay (evidence.tests)
- [ ] a dispatched live job green on the final pin - run id
- [ ] a c-v2.0.0-rcN built on the final pin - its release run's `live` legs green before the pre-release is published (C release waits for them; a red leg publishes nothing) - and smoke-tested as in STEP-T2-130 (the pin move changes the shipped binary; c/docs/RELEASING.md 'an rc of the same code was tested') - DECISIONS-TO-CONFIRM item 53, confirmed; this is c-v2.0.0-rc2
- [ ] attended physical run recorded (the checks named in Notes) - the non-attended part done 2026-12-13 on prod.ence.do (evidence.tests); init / wipe / phone are the user's manual tests on rc2
- [ ] docs checklist: root README (implementations table, versions and dates, Download), c/README.md, KNOWN-ISSUES.md, c/docs/RELEASING.md 'Final release'
- [ ] ARCHITECTURE section 7 T2 gate passed; TRACE regenerated (C column: every approved REQ implemented / verified or named with its reason)
- [ ] c-v2.0.0 suggested to the user (merge development -> main, annotated tag); its release run publishes only after its `live` legs passed on the tag - run id
