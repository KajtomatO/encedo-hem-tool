# T2 impact analysis (REQUIREMENTS-MANAGEMENT.md section 6.2)

**hem-tool 2.0.0 on encedo-hem-c-api 2.0.0-rc1 (device firmware 1.3.x)**

Status: APPROVED by the user 2026-12-13 ("IMPACT-ANALYSIS.md is
acepted"), as written. Section 6.2 step 5 (section 7 below) is applied in
the working tree, uncommitted:

- step 1: the 24 revised texts replaced their files in `requirements/`,
  each at `status: draft` until the user re-approves it; `revised/` is
  removed (its texts are in git history at c550433), and so is the
  BACKLOG item 9 text it held (BACKLOG.md carries it);
- step 2: `scripts/trace_cfg.py` has the section 5 REVERIFY cells and a
  new STAMP / TOTALS_NOTE / OPEN_CRITERIA; the two OPEN criteria are
  closed, because the user accepted DECISIONS items 6 and 33 the same day
  (REQ-TOOL-008 rev 4, REQ-TOOL-021 rev 8);
- step 3 waits: the T2 steps go into `workplan/todo/` only after the
  decomposition (STEPS.md) is approved;
- step 4, the TRACE regeneration, is the lead's.

Changed after the approval, by the user's answers of 2026-12-13 on
DECISIONS-TO-CONFIRM.md (item 1: the top-help cap dropped; item 16: an
empty passphrase is sent) and their requests of the same day, each in a
dated revision note, still `draft`: REQ-TOOL-019 rev 6, REQ-TOOL-020
rev 7-8, REQ-TOOL-028 rev 10, REQ-TOOL-067 rev 2, the new REQ-TOOL-068
(URL scheme), REQ-PKG-001 rev 3 / REQ-PKG-003 rev 6 / REQ-PKG-005 rev 5
(the SDK's final 2.0.0 pinned, hem-playground c740331) and REQ-PKG-004
rev 4 (dev's target resolution). So the rows below on the 45-line page
(sections 2.1, 4 TOOL-020, 5 REQ-TOOL-020), the common `2` "an empty
answer" (section 3.1) and the rc1 pin (sections 4 PKG-001, 5
REQ-PKG-001) describe the state that was approved, not the current one.

As produced (2026-12-05), per section 6.2 step 4, nothing had been
applied:

- every approved REQ file in `requirements/` is unchanged;
- `scripts/trace_cfg.py` is unchanged;
- no step file is in `workplan/todo|doing|done`;
- the ARCHITECTURE.md section edits and the other docs / vector edits are
  drafted in the working tree only, uncommitted (section 1 items 3 and 4).

The proposed texts of the approved REQs that change are in
`workplan/T2-proposal/revised/`. Each is at `status: draft`, with its
revision bumped and the change stated in its `revision` comment. A human
approves this report (possibly trimmed) before any of section 6.2 step 5
happens. Claude never approves a REQ.

The new, independent REQs (REQ-TOOL-031 ... 067, REQ-PKG-005) are not
section 6.1 changes. They were added to `requirements/` at
`status: draft`, as section 6.1 allows. They appear below only where an
approved REQ depends on them.

## 1. Trigger and changed items

Trigger: Claude is about to make section 6.1 changes. The implementation
in the uncommitted working tree no longer meets the criteria of most
approved REQs as written. The user's decisions of 2026-12-05 (quoted in
DECISIONS-TO-CONFIRM.md) change their meaning:

- firmware 1.3.x only;
- exit 15 / 16;
- the "everything bound" scope;
- the removed flags;
- the live CI job;
- the rc / final release rule;
- after rc1: the disk0 default ("Refer default in encedo-manager",
  REQ-TOOL-021 rev 7, REQ-TOOL-028 rev 9) and the release waiting for the
  live job ("Make release wait", REQ-PKG-003 rev 5; the new REQ-PKG-005
  rev 4).

Changed items:

1. **Approved REQs whose text changes.** There are 24:
   - from the design round (21): REQ-PKG-003, REQ-PKG-004, REQ-TOOL-003,
     004, 005, 006, 007, 008, 009, 010, 011, 012, 014, 016, 018, 019, 020,
     021, 022, 027 and 028;
   - added by this re-check of every approved REQ against the code (3):
     REQ-PKG-001, REQ-TOOL-015 and REQ-TOOL-023.
2. **Conformance vectors.**
   - `conformance/exit-codes.json` is changed.
   - `conformance/qr-payload.json` is unchanged (checked).
   - New: `conformance/byte-values.json`, `hpke-envelope.json` and
     `cipher-envelope.json`.
   - `conformance/README.md` has rows for the new files.
3. **ARCHITECTURE.md sections.** Approved REQs trace to sections 3, 4
   and 5, so editing them is itself a section 6.1 change, covered by this
   report and applied only after the human approves it. The changed
   sections (drafted in the working tree by the docs pass, see
   docs-changed.txt):
   - section 1: the dated decisions 9-15, the 1.x line, the "Not yet
     approved" note;
   - section 3: the CLI's 2.0 command set, exit 15 / 16, the removed
     flags;
   - section 4: the testing policy - the live job, the disposable and
     physical labels;
   - section 5: the pin split, the `c/tests` layout, the release rules
     (the live job in c-live.yml, the release waiting for it);
   - section 7: the T2 entry and its proposed gate.
   - The headings and therefore the anchors stay as they are (see
     anchors-needed.txt).
   - REQs tracing those anchors are covered below. No REQ outside the
     changed set needs a text change because of them.
4. **Docs and vectors drafted ahead of approval - do not commit yet.**
   The working-tree edits of ARCHITECTURE.md, README.md, c/README.md,
   c/docs/RELEASING.md, KNOWN-ISSUES.md, BACKLOG.md, conformance/README.md
   and conformance/exit-codes.json (and the new vector files) describe
   the proposed state. They must not be committed before this report is
   approved: until then the approved REQ-TOOL-010 (its "1: transient key"
   exit) and REQ-TOOL-016 rev 7 (`ext pair` exit 4 on the device's 406)
   disagree with the changed exit-codes.json, which breaks the
   conformance/README.md rule "the requirement's revision names the
   change, the vector follows". On approval they are committed together
   with the revised REQ texts (section 7).

## 2. Affected set

### 2.1 Approved REQs reachable through `depends_on`

The dependents of the changed set that are not in it themselves:

| REQ | depends on (changed) | verdict |
|---|---|---|
| REQ-PKG-002 public API only | REQ-PKG-001 | No text change. The `public_api_only` gate is green over the 2.0 sources: 45/45 unit entries on gcc, clang, wolfSSL and ASan, 2026-12-05. Package mode still builds with no SDK source on the include path (the local package.sh run against `encedo-hem-2.0.0-rc1-linux-x86_64`). **No action.** |
| REQ-TOOL-025 --version | REQ-TOOL-020 | No text change. `hem-tool 2.0.0` / `sdk:       encedo-hem 2.0.0`; the usage line still ends `hem-tool --version` on the 45-line page. One observation: an rc SDK prints its final version (2.0.0), so the label is only in the asset names and README.txt (REQ-PKG-003 rev 4 owns that). **No action.** |

### 2.2 Approved REQs outside the changed set, checked against the code

Each was re-read against the final code. Its criteria still hold as
written.

| REQ | what changed around it | verdict |
|---|---|---|
| REQ-TOOL-001 status | Extra health lines (REQ-TOOL-053), the firmware verdict (REQ-TOOL-031: the report first, then exit 15), status moved into hem-tool-core (status_cmd.c). | Criteria hold; additive. Re-verified by test_restart_wait `test_status_report` and test_system_live. A pre-existing inaccuracy is left: "missing both yields a usage error" has been superseded by REQ-TOOL-017's default URL since 2026-08. **No action.** |
| REQ-TOOL-002 checkin | 409 -> 16; "applies after a reboot" note for a stored renewal. | Criteria hold. **No action.** |
| REQ-TOOL-013 selftest | Per-test runtime flags, CC-mode mask, fls_raw printed; 409 -> 16; the prompt. | Criteria hold. "Missing passphrase -> exit 2" stays true without a terminal (the unit case). **No action.** |
| REQ-TOOL-017 default URL | none | **No action.** |
| REQ-TOOL-024 startup check | The removed-flag check also runs before the init; the closing help line now reads "12 crypto library, ...". | Criteria hold (tool_startup_cli green). **No action.** |
| REQ-TOOL-029 ASCII | Many new sources. | The `ascii_strings` gate is green. **No action.** |
| REQ-TOOL-030 conformance vectors | New vector files; exit-codes.json changed (section 3). | The normative text already foresees "further files with the requirements that need them". Criterion 1's file list still holds. Criterion 2: `conformance_sync` now also compares every per-command help page and the byte-values rows; the two envelope files are read at run time by their tests (allowed: "check against those files"). The cell must be re-verified because its vectors changed (section 6.1, last bullet). **Re-verify.** |

### 2.3 Steps

| step | in done/ | implements | affected? | proposed action |
|---|---|---|---|---|
| STEP-T1-010 skeleton | yes | PKG-001, TOOL-030 | yes (pin, vectors) | **Do not reopen.** T1 is released (c-v1.3.0, 2026-10-28) and its evidence is 1.3.0's. The rework is new T2 steps (STEPS.md): STEP-T2-010 (pin), STEP-T2-020 (vectors). |
| STEP-T1-020 tests and gates | yes | PKG-002, PKG-004, TOOL-030 | yes (labels, gates) | Do not reopen; STEP-T2-110 (labels / live job), STEP-T2-020 (gates). |
| STEP-T1-030 version | yes | TOOL-024, TOOL-025 | no (2.2) | none |
| STEP-T1-040 package mode | yes | PKG-001, PKG-003 | yes (label, rc guard) | Do not reopen; STEP-T2-010. |
| STEP-T1-050 workflows | yes | PKG-003, PKG-004 | yes (pin step, live job) | Do not reopen; STEP-T2-010 (pin step), STEP-T2-110 (live job). |
| STEP-T1-060 docs | yes | - | yes (docs) | STEP-T2-120 |
| STEP-T1-070 gate | yes | - | no | none |

No step is in `todo/` or `doing/`. The REQ-TOOL-0xx REQs other than 024 /
025 / 030 were imported from encedo-hem-c-api with their implementation.
No T1 step lists them, so their only affected artefacts are the code and
test tags in section 4.

## 3. Conformance vectors

### 3.1 `conformance/exit-codes.json` (changed)

What changes, and the REQ that pins each change:

| change | REQ |
|---|---|
| `$comment`: "REQ-TOOL-003 ... 066", "hem-tool 2.0.0 on encedo-hem 2.0", per-command help pages | 030 |
| common `1`: "... including a request the device rejected (HTTP 400)" | 037 (new) |
| common `2`: removed options named; no passphrase = EHEM_PASSPHRASE unset and no terminal, an empty answer, two different answers for init-device; "refused before anything was sent" | 020 rev 6, 039, 067 (new) |
| common `15` firmware not supported (below 1.3.0 or no readable version) | 031 (new) |
| common `16` device state (409 / 503) | 032 (new) |
| `cert-install` `2`: "an install is needed but no passphrase (after the check-in)" | 003 rev 3, 067 |
| `random`: the "1: transient key" text removed -> `{}` | 010 rev 3 |
| `logs` split into `logs list` / `logs get` / `logs key` (`3` = invalid proof) - one key per registry command, which the gate needs | 012 rev 3 |
| `ext pair` `4`: "(406: slots full / already paired)" -> "(409: already paired, storage full or not ready, busy)" | 016 rev 8, 032 |
| `init-device` / `init-wizard` `3`: "(406)" -> "(409, confirmed by its status)" | 021 rev 6, 028 rev 8, 032 |
| new entries for the 2.0 commands: keys import, verify, ecdh, mac gen / verify, cipher encrypt / decrypt / wrap / unwrap, attest show / token, hpke seal / open, xwing pub / encaps / decaps, kdf, otp code / verify / derive, config, defrag check / start (47 commands in all, equal to the registry - checked both ways) | 041 ... 066 (new) |

- **Why:** user decision (3) of 2026-12-05 for 15 / 16 / 400; decisions
  (4) and (5); the firmware 1.3.x statuses.
- **Gate:** `conformance_sync` (unit label). Every `HEM_*` exit constant
  in `c/src/*.h` is in the JSON; every registry command has an entry;
  every per-command help page lists exactly the JSON's codes. It was
  negative-tested (an extra code, an extra common code, a deleted
  command, a changed vector) and is green on all four builds,
  2026-12-05.
- **Observed live** (hem-playground 2026-12-05, live2 / live3): every
  exit code seen is in the file for its command or is common.
- **Action:** record the change with the approval. Re-verify REQ-TOOL-030
  and the owning REQs' cells (section 5). The `ext pair` page prints a
  shorter text for 4 ("409: already paired, storage full, busy"). The
  gate compares codes, not texts; harmonise in STEP-T2-120 if wanted.

### 3.2 `conformance/qr-payload.json` (unchanged)

REQ-TOOL-016 rev 8 does not change the pairing payload (still the SDK's
`ehem_ext_qr_payload`). The known answers pass through `conformance_sync`
and test_ext_tool on SDK 2.0.0-rc1. **No action.**

### 3.3 New vector files (additions, pinned by draft REQs)

| file | pins | REQ (draft) | checked by |
|---|---|---|---|
| `byte-values.json` | the `hex:` / `b64:` / `file:` / `text:` decoding, empty = absent, refused values | REQ-TOOL-040 | `conformance_sync`: every vector is a row of test_bytes_arg.c |
| `hpke-envelope.json` | `hem-tool-hpke-v1`: 3 write vectors, 9 accepted and 21 refused reads | REQ-TOOL-043 | test_hpke_envelope (reads the JSON at run time) |
| `cipher-envelope.json` | `hem-tool-cipher-v1`: 3 write vectors, 6 accepted and 17 refused reads | REQ-TOOL-061 | test_cipher_envelope (reads the JSON at run time) |

No approved REQ pins them, so there is no reverify cell. They become
binding with their REQs' approval. `conformance/README.md`: the
exit-codes row read "REQ-TOOL-003 ... 054" while the JSON says "... 066";
the parallel docs pass of 2026-12-05 (docs-changed.txt) corrected the row
in the working tree.

## 4. Per changed REQ: what, why, steps, tags, action

Abbreviations:

- **D(n)**: user decision (n) of 2026-12-05.
- **tags**: the files that carry `implements:` / `verifies:` for the
  REQ. `src/` = `c/src/`; `t/` = `c/tests/`.
- **T2**: the proposed step that re-verifies the REQ (STEPS.md).

All C cells are `verified` in the current TRACE (2026-10-28) except
PKG-001 / PKG-003 (`implemented`, gate-proven).

| REQ | rev | what changes | why | T1 done steps | tags (code / tests) | action |
|---|---|---|---|---|---|---|
| PKG-001 SDK consumption | 1 -> 2 | The pin is two values (`HEM_TOOL_SDK_VERSION` 2.0.0, `HEM_TOOL_SDK_TAG` 2.0.0-rc1); the submodule at `v<label>`, checked with `git tag --points-at`; the package by label; `ehem::test-support`. | The SDK's rc builds as its final version (D1: tags on the SDK's 2.0.0-rcN). | 010, 040 | CMakeLists.txt, cmake/sdk-version.cmake, scripts/release/fetch-sdk.sh / - | rework done in tree; re-verify (STEP-T2-010) |
| PKG-003 release | 3 -> 5 | Label in the archive README; a final `c-v` refuses an `-rc` SDK label; two-tier gate (rc on the virtual HEM, final after the final SDK + a physical 1.3.x run); 1.3.0 stays for firmware 1.2.x. Rev 5: the release / pre-release is published only after the live job (REQ-PKG-005 rev 4) passed on the same tag - c-release.yml calls c-live.yml on `c-v*` tags, `release` needs `[linux, windows, live]`; `contents: write` on the release job only. | D1; "Make release wait" (2026-12-05) | 040, 050 | c-release.yml, scripts/release/package.sh, release-notes.sh / - (the waiting rule is checked by t/unit/check_ci_workflow.cmake, whose `verifies:` tag names REQ-PKG-005) | rework done in tree (guard, release waits for live); re-verify at the rc and final gates (STEP-T2-130 / 140) |
| PKG-004 CI legs and labels | 1 -> 3 | Five labels (unit, integration, disruptive [empty], disposable, physical); live labels only in the live job; `ci_workflow` offline check. | D2 | 020, 050 | c-ci.yml (the live labels run in c-live.yml since the restructure of 2026-12-05; its criteria unchanged), t/CMakeLists.txt / t/disposable/hem_disposable.h, t/support/hem_live.h, t/unit/check_tests_backend_free.cmake | re-verify (STEP-T2-110); the "next push" criterion is open |
| TOOL-003 cert-install | 2 -> 3 | Passphrase from the env or the prompt, asked lazily (the exception of REQ-TOOL-067); exit 2 after the check-in. Re-check additions: the firmware 1.3.x stored-renewal path; the live test under `physical`. | D5, D2; firmware 1.3.1 newcrt "OK" | - | src/cert_install.h, src/main.c / t/unit/test_cert_install.c | re-verify (STEP-T2-010, 080); live = physical, at the final gate |
| TOOL-004 keys list | 2 -> 3 | Credential wording (no `--passphrase`). | D5 | - | src/keys.c, keys.h, main.c / t/unit/test_keys.c, t/integration/test_keys_live.c | re-verify (STEP-T2-030, 080) |
| TOOL-005 protected-key policy | 2 -> 3 | Classification also by type (GENERIC_DER, CERT, DER-PKEY) and by descr (EXTAID). | D4 ("protected by type/descr") | - | src/keys.c, keys.h / t/unit/test_keys.c | re-verify (STEP-T2-030); the label/type facts on hardware open |
| TOOL-006 keys rm | 2 -> 3 | Credential wording; one acquisition `keymgmt:list keymgmt:del` (033); the defrag hint. | D5, D4 | - | src/keys.c, keys.h, main.c / t/unit/test_keys.c, t/integration/test_keys_rm_live.c | re-verify (STEP-T2-030, 080) |
| TOOL-007 keys pub | 2 -> 3 | Credential wording; label / created / system-record notes. | D5 | - | src/keys.c, keys.h, main.c / t/unit/test_keys_pub.c, t/integration/test_keys_live.c | re-verify (STEP-T2-030, 080) |
| TOOL-008 sign | 2 -> 3 | ML-DSA through `--alg`; `--deterministic`; `--p1363`; DER default (OPEN); 400 -> 1, 409 -> 16; http:// refused. | D4, D3 | - | src/sign.c, sign.h, main.c / t/unit/test_sign_tool.c, check_tool_startup.cmake, t/integration/test_sign_verify_live.c | re-verify (STEP-T2-040); the OPEN criterion stays open until DECISIONS item 6 |
| TOOL-009 keys gen | 3 -> 4 | Six mode literals, SHA1, label / descr limits local, NIST default re-founded, 400 -> 1, full storage -> 16. | D4, D3 | - | src/keys.c, keys.h, main.c / t/unit/test_keys_gen.c, test_tool_order.c, t/integration/test_keys_live.c | re-verify (STEP-T2-030) |
| TOOL-010 random | 2 -> 3 | No key; `--kid` removed (exit 2); N 1..8192; exit-codes entry `{}`. | SDK 2.0 dropped the keyed form; D4 | - | src/random.c, random.h / t/unit/test_random_tool.c, test_tool_order.c, t/integration/test_random_live.c | re-verify (STEP-T2-040) |
| TOOL-011 keys update | 3 -> 4 | Per-field update, `--descr ""` removes, one acquisition, the classifier, read-only records -> 16. | firmware 1.3.x; D3 | - | src/keys.c, keys.h, main.c / t/unit/test_tool_m7.c, test_tool_order.c | re-verify (STEP-T2-030) |
| TOOL-012 logs | 2 -> 3 | `logs key` host challenge + local verify (exit 3); list pages; current session line; get of the open file -> 16. | D4 | - | src/logs.c, logs.h, main.c, osrand.c / t/unit/test_tool_m7.c, test_tool_order.c, t/integration/test_system_live.c | re-verify (STEP-T2-040) |
| TOOL-014 reboot | 2 -> 3 | Restart rule: down-then-back OR lower uptime; any bearer; 409 -> 16; settle phase. | virtual HEM restarts in the request; D2 | - | src/main.c, reboot_cmd.c, restart_wait.c / t/unit/test_reboot_tool.c, test_restart_wait.c, t/disposable/test_reboot_disposable.c | re-verify (STEP-T2-050, 110) |
| TOOL-015 tls-recover | 2 -> 3 | Status probe always; post-init format wait, exit 16 when it does not finish; prompt; firmware check. | firmware 1.3.x post-init format; D3, D5 | - | src/main.c, recover.c, recover.h / t/unit/test_recover.c | re-verify (STEP-T2-010); success path physical-only |
| TOOL-016 ext | 7 -> 8 | pair: one login for a scope set, exit 4 re-keyed 406 -> 409, stray-pairing line; list via the classifier; login `--scope` grammar. Re-check: synopsis `--no-qr` / `--notify-url` (the `--label-note` slip removed). | firmware 1.3.x; D3 | - | src/ext_cmd.c, ext_cmd.h, main.c / t/unit/test_ext_tool.c, test_tool_order.c | re-verify (STEP-T2-040); pair / login attended (phone) at the final gate |
| TOOL-018 --mobile | 4 -> 6 | One push per command (033); notice names the scope set; the `--mobile` + `--passphrase` error gone with the flag; `--mobile` suppresses the prompt. | D4, D5 | - | src/ext_cmd.c, main.c, tool_auth.c, tool_auth.h / t/unit/test_passphrase_prompt.c, test_tool_auth.c | re-verify (STEP-T2-080); a real push attended at the final gate |
| TOOL-019 auth grouping | 3 -> 5 | Membership: every 2.0 command; families one line per auth group; defrag start class conditional. | D4 | - | src/registry.c, registry.h / t/unit/test_registry.c | re-verify (STEP-T2-020, 090) |
| TOOL-020 help | 4 -> 6 | Families folded; per-command exit rows; closing line with 12 / 13-14 / 15 / 16; `--passphrase` row gone; 45-line cap kept by four compactions. | D4, D5 | - | src/main.c, registry.c, registry.h, t/unit/check_conformance_sync.cmake / check_tool_startup.cmake, test_passphrase_prompt.c, test_registry.c | re-verify (STEP-T2-020, 080, 090); the top page equals the REQ's block byte for byte (checked 2026-12-05) |
| TOOL-021 init-device | 4 -> 7 | 409 + status -> 3, other 409 -> 16, 406 -> 1; local limits; `--policy`; sectors; CSR as PEM; format wait; next step tls-recover (OPEN); `--master-words` / `--master-secret-hex` removed; `--master-file`; prompt asked twice. Rev 7: the `--disk0-size` default is Encedo Manager's rule - a quarter of the card the status reports, in whole GiB, clamped to 1 .. card - 1 GiB; hem-tool's fallback 8388608 (4 GiB) when the card size is unknown or under 2 GiB (DECISIONS item 56, answered: 4 GiB); one status read before the check-in when the option is not given; the progress line names the source. | D3, D5, D6 (answered 2026-12-05: "Refer default in encedo-manager"); firmware 1.3.x | - | src/init_cmd.c, init_cmd.h, main.c, registry.c / t/unit/test_init_tool.c (incl. `test_disk0_default_rule`, `test_disk0_default_from_status`), check_tool_startup.cmake, test_registry.c, test_tool_order.c, t/disposable/test_wipe_disposable.c | re-verify (STEP-T2-050, 080) |
| TOOL-022 wipe-device | 3 -> 4 | No devid; what a classic wipe keeps on 1.3.x; the mode; `--wait` restart rule; 409 -> 16. | firmware 1.3.x (live-notes N1) | - | src/wipe.c, wipe.h, restart_wait.c / t/unit/test_wipe.c, test_restart_wait.c, test_tool_order.c, t/disposable/test_wipe_disposable.c | re-verify (STEP-T2-050, 110) |
| TOOL-023 recovery | 2 -> 3 | Case 2 stored-renewal variant (login + reboot, no install); case 1 stored-renewal note; firmware check; 16; prompt up front. | firmware 1.3.1; D3, D5 | - | src/recovery.c, recovery.h / t/unit/test_recovery.c | re-verify (STEP-T2-010); case 2/3 live only at an incident |
| TOOL-027 key types | 3 -> 4 | 24 types (SHA1), exact raw signature sizes, modes per type, hints of 2.0 commands. | D4 | - | src/keytypes.c, keytypes.h, main.c, registry.c / t/unit/test_keytypes.c, check_tool_startup.cmake | re-verify (STEP-T2-030); finding: hints stale for the round-3 commands (DECISIONS item 48) |
| TOOL-028 init-wizard | 6 -> 9 | Firmware check first; three policy questions; firmware 1.3.x limits; sectors; removed flags get the removal message. Rev 9: one status read after the firmware check (two read-only requests before the typed confirmation); the disk0-size question offers init-device's default (REQ-TOOL-021 rev 7) and names the rule. | D4, D5, D6 (answered 2026-12-05) | - | src/main.c, prompt.c, registry.c, wizard.c, wizard.h, init_cmd.c / t/unit/test_wizard.c (incl. `test_disk0_default_from_card`), test_prompt.c, test_registry.c, check_tool_startup.cmake | re-verify (STEP-T2-050, 080) |

**Changes after rc1 (two user answers of 2026-12-05).** Both are in the
working tree, uncommitted; the unit suite is 45/45 on gcc, clang,
wolfSSL and ASan with them.

- *"Refer default in encedo-manager"* (decision (6)): REQ-TOOL-021 rev 7
  and REQ-TOOL-028 rev 9 (rows above). Code: c/src/init_cmd.c,
  init_cmd.h (`hem_init_default_disk0`, `HEM_INIT_SECTORS_PER_GIB`),
  wizard.c, registry.c (the `init-device` page and `--disk0-size` row,
  the `init-wizard` page). Tests: t/unit/test_init_tool.c,
  test_wizard.c, test_registry.c (pinned help strings). The value the CI
  live job sends is unchanged (the playground reports a 14 GiB card ->
  4 GiB = 8388608). The fallback for an unknown card stays 4 GiB
  (DECISIONS item 56, answered 2026-12-05). Step: STEP-T2-050.
- *"Make release wait"* (DECISIONS item 54, decision (7)): revised
  REQ-PKG-003 rev 5 (row above) and the draft REQ-PKG-005 rev 4 (new, not
  a section 6.1 change: the job is the reusable workflow, called by C CI
  on a dispatch and by C release on `c-v*` tags, the release needing it).
  Files: .github/workflows/c-live.yml (new - `git add`), c-ci.yml (the
  `live` caller, dispatch only; the path filters name the two other
  workflows), c-release.yml (the `live` caller on tags, `needs: [linux,
  windows, live]`, `contents: write` moved to the release job, the
  download filtered to `release-*`); t/unit/check_ci_workflow.cmake and
  its registration in t/unit/CMakeLists.txt (three `-D` workflow paths);
  c/dev (`pg_pin` reads c-live.yml). REQ-PKG-004 rev 3's text still
  holds (the live labels only in the live job). Steps: STEP-T2-110, 130,
  140.
- Docs: ARCHITECTURE.md section 1 items 14-15, sections 4, 5.1, 6, 7 T2
  and 8 risks 7 and 9; README.md; c/README.md; c/docs/RELEASING.md
  (docs-changed.txt).

**Revision numbers.** Several proposed revisions skip numbers:
REQ-TOOL-018 4 -> 6, 019 3 -> 5, 020 4 -> 6, 021 4 -> 7, 028 6 -> 9,
REQ-PKG-003 3 -> 5 and REQ-PKG-004 1 -> 3. Each drafting round of
2026-12-05 bumped the revision (021 rev 7, 028 rev 9 and PKG-003 rev 5
are the user's answers given after rc1: the disk0 default and the release
waiting for the live job). The implementation's comments cite those
numbers ("REQ-TOOL-020 rev 6", "REQ-TOOL-021 rev 6" and "rev 7",
"REQ-TOOL-028 rev 8" and "rev 9", "REQ-TOOL-018 rev 6", "REQ-TOOL-039
rev 2"), so the proposal keeps them rather than renumbering.
The intermediate revisions never existed in the repository; git history
shows one edit per REQ. There is one mismatch: code comments cite
"REQ-PKG-004 rev 4", but the draft is rev 3. Align it at approval
(DECISIONS item 50).

**OPEN criteria.** Two are carried into the proposed texts, each annotated
with the default taken:

- REQ-TOOL-008: the ECDSA default output (DER).
- REQ-TOOL-021: the next step naming tls-recover.

They stay unchecked until the user decides (DECISIONS items 6 and 33).

## 5. Proposed `needs-reverify` cells (`scripts/trace_cfg.py`, after approval)

To be pasted into `REVERIFY` when the report is approved (section 6.2
step 5), together with each REQ's file replaced by its proposed text
(`status: draft` until the human re-approves it). The cells clear on the
first section 4.3 run after the named T2 step is in `done/` with its
evidence.

```python
REVERIFY = {
    "REQ-PKG-001": {"c": "pin split into version + label (SDK 2.0.0-rc1) - STEP-T2-010"},
    "REQ-PKG-003": {"c": "rc guard, label in README.txt, two-tier gate, release waits for live - STEP-T2-010/110, proven at STEP-T2-130/140"},
    "REQ-PKG-004": {"c": "five labels, live labels only in the live job - STEP-T2-110"},
    "REQ-TOOL-003": {"c": "prompt (lazy), stored-renewal path, physical label - STEP-T2-010/080"},
    "REQ-TOOL-004": {"c": "credential wording (no --passphrase) - STEP-T2-030/080"},
    "REQ-TOOL-005": {"c": "classification by type and descr - STEP-T2-030"},
    "REQ-TOOL-006": {"c": "one acquisition, credential wording - STEP-T2-030/080"},
    "REQ-TOOL-007": {"c": "credential wording, record notes - STEP-T2-030/080"},
    "REQ-TOOL-008": {"c": "ML-DSA, --deterministic, --p1363, DER default (OPEN) - STEP-T2-040"},
    "REQ-TOOL-009": {"c": "six modes, SHA1, local limits, 400->1, 409->16 - STEP-T2-030"},
    "REQ-TOOL-010": {"c": "keyless random, --kid removed, 1..8192 - STEP-T2-040"},
    "REQ-TOOL-011": {"c": "per-field update, classifier, read-only -> 16 - STEP-T2-030"},
    "REQ-TOOL-012": {"c": "logs key challenge + local verify, list paging, 16 - STEP-T2-040"},
    "REQ-TOOL-014": {"c": "restart rule (lower uptime), any bearer, 16 - STEP-T2-050/110"},
    "REQ-TOOL-015": {"c": "post-init format wait (16), prompt, firmware check - STEP-T2-010"},
    "REQ-TOOL-016": {"c": "pair scope set, exit 4 on 409, classifier, --scope grammar - STEP-T2-040"},
    "REQ-TOOL-018": {"c": "one push per command, prompt suppressed by --mobile - STEP-T2-080"},
    "REQ-TOOL-019": {"c": "membership of the 2.0 commands - STEP-T2-020/090"},
    "REQ-TOOL-020": {"c": "families, exit rows, 45-line compactions, --passphrase removed - STEP-T2-020/080/090"},
    "REQ-TOOL-021": {"c": "1.3.x outcomes, --policy, sectors, Encedo Manager's disk0 default, PEM CSR, removed flags, prompt x2 - STEP-T2-050/080"},
    "REQ-TOOL-022": {"c": "no devid, 1.3.x wipe text, restart rule, 16 - STEP-T2-050/110"},
    "REQ-TOOL-023": {"c": "stored-renewal case 2, firmware check, 16, prompt - STEP-T2-010"},
    "REQ-TOOL-027": {"c": "24 types, raw sizes, modes, 2.0 hints - STEP-T2-030"},
    "REQ-TOOL-028": {"c": "firmware check first, status read, disk0 default, policy questions, removed flags - STEP-T2-050/080"},
    "REQ-TOOL-030": {"c": "exit-codes.json changed (15/16, 2.0 commands), new vector files - STEP-T2-020"},
}
```

No `needs-reverify` is proposed for REQ-PKG-002, REQ-TOOL-001, 002, 013,
017, 024, 025 or 029 (section 2).

## 6. Defects and inconsistencies found by the re-check

Reported only. Per the task, nothing under `c/` was changed.

1. **REQ-PKG-005 has no `implements:` tag.**
   `.github/workflows/c-ci.yml` line 216 reads "# REQ-PKG-005 (draft): the
   live suite ...", without the `implements:` keyword. trace_gen therefore
   shows the cell "in progress" (test tags only).
   - Fix: STEP-T2-110. Done 2026-12-05; since the restructure the tag
     sits above the job in `.github/workflows/c-live.yml` and above its
     two callers in c-ci.yml and c-release.yml.
2. **`keys types` hints are stale** (c/src/keytypes.c). They name SDK
   functions where hem-tool 2.0 has commands: `ecdh`, `cipher`, `mac`,
   `verify`.
   - Fix: DECISIONS item 48.
3. **Code comments cite "REQ-PKG-004 rev 4"**, but the draft is rev 3.
   - Fix: DECISIONS item 50.
4. **conformance/README.md: the exit-codes row range was stale**
   ("... 054"). Corrected in the working tree by the docs pass
   (docs-changed.txt); to be committed with STEP-T2-120, after
   approval (section 1 item 4).
5. **The approved REQ-TOOL-016 rev 7 is wrong about `ext pair`.** It
   already listed `ext pair [--label-note <s>]`; that option never
   existed. The proposed rev 8 corrects it.
6. **The committed docs say `--passphrase` is deprecated** (README.md,
   ARCHITECTURE.md section 3, BACKLOG.md item 9) and name
   `c/tests/disruptive` as the live test's home. The docs pass of
   2026-12-05 (docs-changed.txt) rewrote these in the working tree
   (BACKLOG item 9 from `revised/BACKLOG-item-9.md`); commit with
   STEP-T2-120, after approval (section 1 item 4).

## 7. Applying it, once approved (section 6.2 step 5)

Approved 2026-12-13; steps 1 and 2 are applied (uncommitted), step 3
waits for the decomposition's approval, step 4 is the lead's (see the
status at the top).

1. Replace each changed REQ in `requirements/` with its proposed text from
   `revised/`. Each keeps `status: draft` until the human re-approves it
   (Claude never approves). Only now may the docs and vectors of section 1
   items 3 and 4 be committed, together with these texts.
2. Paste section 5 into `scripts/trace_cfg.py`. Update STAMP,
   TOTALS_NOTE and OPEN_CRITERIA, which then name:
   - the two OPEN criteria;
   - the attended criteria waiting for the physical run.
3. Do not reopen any T1 step. Create the T2 steps (STEPS.md) in
   `workplan/todo/` after the decomposition is approved (section 5.3).
4. `python3 scripts/trace_gen.py requirements/TRACE.md`, then report.

## 8. Addendum 2026-12-13: the top-help cap (DECISIONS item 1) - APPROVED 2026-12-13, applied

The user's answer to item 1 ("I do not see a need to reducue it so, it can
be bigger.") dropped the 45-line cap (REQ-TOOL-020, draft). Two APPROVED
REQs still state the cap; their behaviour is unchanged, only the cap
sentence is wrong now. Proposed wording-only revisions (not applied -
changing an approved REQ needs the user's approval, section 6.2):

| REQ | where | now | proposed |
|---|---|---|---|
| REQ-TOOL-025 rev 6 -> 7 | statement, line 41 | "The top-level help stays within its 45-line cap: `--version` is folded into the existing usage lines, not a new option line." | "`--version` is folded into the existing usage lines of the top-level help, not a new option line." |
| REQ-TOOL-025 | criterion, line 91 | "Top-level help <= 45 lines with the usage line amended (test_registry test_top_page_shape stays green)." | "The top-level help's usage line names `hem-tool --version` (test_registry test_top_page_shape)." - the recorded 43-line note kept as history |
| REQ-TOOL-024 rev 10 -> 11 | criterion, line 184 | "the exit code in the help page's exit-code note (page still <= 45 lines, REQ-TOOL-020)" | "the exit code in the help page's exit-code block (REQ-TOOL-020)" |

Affected code and tests: none (test_registry already checks the usage line
and the exit-code block). Each file goes to `status: draft` with the
revision note, then back to the user for approval. Needs-reverify: none
(no behaviour change).

**Approved 2026-12-13** (user: "Approve"). Applied the same day:
REQ-TOOL-025 rev 7 and REQ-TOOL-024 rev 11, both `status: draft` until
the user re-approves them with the other T2 drafts.
