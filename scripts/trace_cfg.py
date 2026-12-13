# Hand-kept prose for scripts/trace_gen.py — edited before each regeneration.

# Generation stamp: what happened since the last matrix.
STAMP = (
    "Generated: 2026-12-13 (milestone T2, hem-tool 2.0.0 on SDK 2.0.0 for firmware 1.3.x: the user approved "
    "the section 6.2 impact analysis of the T2 proposal (workplan/T2-proposal/IMPACT-ANALYSIS.md) and the "
    "defaults of DECISIONS-TO-CONFIRM.md (items 1 and 16 changed by the user). The 24 revised REQ texts "
    "replace their files at `status: draft` (re-approval is the user's); 39 new REQs (REQ-TOOL-031...068, "
    "REQ-PKG-005) are drafts. c-v2.0.0-rc1 (021cd2a, SDK 2.0.0-rc1) is published as a pre-release, proven "
    "on the virtual HEM; the working tree pins the SDK's final 2.0.0 (2026-12-13), c-v2.0.0-rc2 is next. "
    "Before: milestone T1, hem-tool 1.3.0 released 2026-10-28.)"
)

# Appended to the Totals line.
TOTALS_NOTE = (
    "Milestone T2 is open: the T2 steps (workplan/T2-proposal/STEPS.md) wait for the approval of the "
    "decomposition; the REQs at `draft` wait for the user's approval. hem-tool 1.3.0 stays the release for "
    "firmware 1.2.2."
)

# Appended to the "implemented without a tagged test" bullet.
UNVERIFIED_NOTE = (
    "REQ-TOOL-001/002/014 (`status`, `checkin`, `reboot`) are driven live and have no `verifies:` unit "
    "test — as in the SDK repository, by convention. REQ-PKG-001 is proven by the CI legs' pin check "
    "and the two SDK modes building, REQ-PKG-003 by the release run and the attended checks recorded in "
    "the REQ itself — neither can carry a `verifies:` unit test."
)

# Deliberately open acceptance criteria, with their reasons.
OPEN_CRITERIA = (
    "the attended criteria wait for the run on a physical firmware 1.3.x device (STEP-T2-140). The two "
    "OPEN user decisions of the proposal (REQ-TOOL-008 DER default, REQ-TOOL-021 next step naming "
    "tls-recover) were settled 2026-12-13 (DECISIONS items 6 and 33 accepted)."
)

# Cells set to needs-reverify by §6.2: {"REQ-ID": {"impl": "why"}}; emptied when the rework lands.
REVERIFY = {
    "REQ-PKG-001": {"c": "pin split into version + label (SDK 2.0.0-rc1, the final 2.0.0 since 2026-12-13) - STEP-T2-010"},
    "REQ-PKG-003": {"c": "rc guard, label in README.txt, two-tier gate, release waits for live - STEP-T2-010/110, proven at STEP-T2-130/140"},
    "REQ-PKG-004": {"c": "five labels, live labels only in the live job - STEP-T2-110"},
    "REQ-TOOL-003": {"c": "prompt (lazy), stored-renewal path, physical label - STEP-T2-010/080"},
    "REQ-TOOL-004": {"c": "credential wording (no --passphrase) - STEP-T2-030/080"},
    "REQ-TOOL-005": {"c": "classification by type and descr - STEP-T2-030"},
    "REQ-TOOL-006": {"c": "one acquisition, credential wording - STEP-T2-030/080"},
    "REQ-TOOL-007": {"c": "credential wording, record notes - STEP-T2-030/080"},
    "REQ-TOOL-008": {"c": "ML-DSA, --deterministic, --p1363, DER default (decided 2026-12-13) - STEP-T2-040"},
    "REQ-TOOL-009": {"c": "six modes, SHA1, local limits, 400->1, 409->16 - STEP-T2-030"},
    "REQ-TOOL-010": {"c": "keyless random, --kid removed, 1..8192 - STEP-T2-040"},
    "REQ-TOOL-011": {"c": "per-field update, classifier, read-only -> 16 - STEP-T2-030"},
    "REQ-TOOL-012": {"c": "logs key challenge + local verify, list paging, 16 - STEP-T2-040"},
    "REQ-TOOL-014": {"c": "restart rule (lower uptime), any bearer, 16 - STEP-T2-050/110"},
    "REQ-TOOL-015": {"c": "post-init format wait (16), prompt, firmware check - STEP-T2-010"},
    "REQ-TOOL-016": {"c": "pair scope set, exit 4 on 409, classifier, --scope grammar - STEP-T2-040"},
    "REQ-TOOL-018": {"c": "one push per command, prompt suppressed by --mobile - STEP-T2-080"},
    "REQ-TOOL-019": {"c": "membership of the 2.0 commands - STEP-T2-020/090"},
    "REQ-TOOL-020": {"c": "families, exit rows, no line cap (80 columns, 2026-12-13), --passphrase removed - STEP-T2-020/080/090"},
    "REQ-TOOL-021": {"c": "1.3.x outcomes, --policy, sectors, Encedo Manager's disk0 default, PEM CSR, removed flags, prompt x2 - STEP-T2-050/080"},
    "REQ-TOOL-022": {"c": "no devid, 1.3.x wipe text, restart rule, 16 - STEP-T2-050/110"},
    "REQ-TOOL-023": {"c": "stored-renewal case 2, firmware check, 16, prompt - STEP-T2-010"},
    "REQ-TOOL-027": {"c": "24 types, raw sizes, modes, 2.0 hints - STEP-T2-030"},
    "REQ-TOOL-028": {"c": "firmware check first, status read, disk0 default, policy questions, removed flags - STEP-T2-050/080"},
    "REQ-TOOL-030": {"c": "exit-codes.json changed (15/16, 2.0 commands), new vector files - STEP-T2-020"},
}

# REQs to detail in the console summary.
SHOW = []
