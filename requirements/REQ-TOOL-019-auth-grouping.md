---
id: REQ-TOOL-019
title: hem-tool auth-requirement transparency in the command listing
status: draft
priority: should
revision: 6   # 2026-12-13 (REQ-TOOL-020 rev 7, user decision on DECISIONS-TO-CONFIRM item 1): the top page lists `sign` and `verify` on their own lines (no shared `sign|verify` line) - the acceptance criterion names them apart; the classes are unchanged. Rev 5 = 2026-12-05 (second set of user decisions, (a)): membership extended with verify, ecdh, mac gen / verify, cipher encrypt / decrypt / wrap / unwrap, attest show / token and keys import - all any-bearer (their scopes: keymgmt:use:<KID>, system:config, any token, keymgmt:imp; none demands sub U); the listing shares one line for sign and verify (REQ-TOOL-020 rev 6). Meaning change (membership) -> draft. Rev 4 = 2026-12-05: hem-tool 2.0 (SDK 2.0.0-rc1, firmware 1.3.x) - membership extended with the 2.0 commands (hpke, xwing, kdf, otp, defrag, config; keys types and init-wizard named), the passphrase-only facts re-sourced to firmware 1.3.x, defrag start's class conditional on the hardware check of REQ-TOOL-052, a family listed as one line per auth group (REQ-TOOL-020 rev 5 - an intermediate draft of 2026-12-05, never in the repository; now rev 6). Meaning change (membership) -> draft, section 6.2 impact to run before approval. Rev 3 = 2026-10-27 (STEP-T1-010): moved from encedo-hem-c-api at 1.2.0, text unchanged. Rev 2 = 2026-10-07 (M10: the "manual recovery" section)
source: user decision 2026-08-06 (M9 scope reshape); rev 5 = user decision 2026-12-05, second set (a) (the new commands; their scopes from encedo-hem-c-api 2.0.0-rc1 crypto.h / keymgmt.h / system.h); rev 2 = user decision 2026-10-07 (M10: "manual recovery" help section); user decision 2026-12-05 (hem-tool 2.0, scope "Everything bound": the new commands); encedo-hem-c-api 2.0.0-rc1 include/ehem/system.h ehem_system_wipeout ("the firmware also demands a passphrase or master session (token sub "U" or "M"): a mobile or authenticator session is refused with 403" - every config write), include/ehem/auth.h ehem_login_mobile (mobile bearers carry the authenticator kid as `sub`; the pairing endpoints demand sub="U"), ehem_system_config / ehem_system_defrag_check ("system:config" from any role), ehem_system_defrag_start ("scope exactly system:config", role not documented); the 1.x source encedo_firmware api_system.c:1060-1066 (firmware 1.2.2) kept as history; moved from encedo-hem-c-api (requirements/REQ-TOOL-019-auth-grouping.md at v1.2.0) by user decision 2026-10-27
depends_on: ["REQ-TOOL-018"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#3-the-cli", "ARCHITECTURE.md#7-milestones"]
---

# hem-tool auth-requirement transparency in the command listing

hem-tool's top-level command listing SHALL group commands by their
authentication requirement - **none**, **any bearer** (passphrase or
`--mobile`), and **passphrase-only** - followed by a separate trailing
section **"manual recovery"** that lists `cert-install` and
`tls-recover` (the building blocks `recovery` drives) in place of their
auth group.

- **Membership** (device facts, data in the command registry):
  - **none:** `status`, `checkin`, `init-device`, `init-wizard` (the
    passphrase they take is input data, not a credential), `keys types`
    (local, no device);
  - **any bearer, mobile-capable:** `keys list / pub / gen / import /
    rm / update`, `sign`, `verify`, `random`, `ecdh`, `mac gen /
    verify`, `cipher encrypt / decrypt / wrap / unwrap`, `hpke seal /
    open`, `xwing pub / encaps / decaps`, `kdf`, `otp code / verify /
    derive`, `attest show / token`, `logs list / get / key`, `ext list`,
    `ext login` (mobile by definition), `config`, `selftest`, `defrag
    check`, `defrag start` (expected - see below), `reboot`;
  - **passphrase-only:** `ext pair` (the pairing endpoints demand token
    `sub="U"`; a mobile bearer carries the authenticator's kid);
    `wipe-device` and `recovery` (config writes demand `sub` U or M on
    firmware 1.3.x; a mobile session gets 403);
  - **manual recovery (trailing section):** `cert-install`,
    `tls-recover` (config writes: passphrase only) - each still states
    its auth class on its own help page (REQ-TOOL-020).
- **`defrag start`** is listed with the bearer commands until the
  attended check of REQ-TOOL-052 shows whether the device accepts a
  mobile bearer for the reclaim; if it does not, the command moves to
  passphrase-only (its `defrag check` sibling stays a bearer command, and
  the `defrag` family then has one line in each group).
- **The listing renders a subcommand family as one line per auth group**
  (REQ-TOOL-020): `keys` (`list|pub|gen|import|rm|update`) in the bearer group
  while `keys types` stays in the none group; `ext` (`list|login`) in the
  bearer group while `ext pair` stays passphrase-only.
- **The grouping is data**, not prose: each command's auth class and its
  section live in the shared command registry (the single source of truth
  REQ-TOOL-020's help renders), and the `--mobile` guard
  (REQ-TOOL-018) reads the same data, so the listing can never drift from
  what the commands enforce.

**Rationale:** the user asked (2026-08-06) for the tool to be honest
about which commands need which access. hem-tool 2.0.0 adds a dozen
subcommands; each needs its class from device facts, and firmware 1.3.x
keeps the two 1.2.2 constraints (pairing needs `sub="U"`, a config write
needs `sub` U or M). Whether a mobile bearer may start a reclaim is not
documented by the device library, so the class of `defrag start` is
settled on hardware rather than guessed.

**Acceptance criteria:**
- [ ] Unit (test_registry `test_auth_classes` extended): every 2.0
      command carries the class listed above; the rendered top page puts
      `keys types` and `init-wizard` under none, the `hpke`, `xwing`,
      `kdf`, `otp`, `defrag`, `config`, `sign`, `verify`, `ecdh`, `mac`,
      `cipher`, `attest` lines under the bearer group, and
      `ext pair`, `wipe-device`, `recovery` under passphrase-only.
- [ ] Unit (test_tool_auth.c `test_auth_class_guard`): `--mobile` is
      refused with exit 2 and zero traffic for every passphrase-only and
      manual-recovery command, and passes for every bearer command.
- [ ] Unit: the folded family lines appear once per group that holds a
      member of the family (`keys` in bearer, `keys types` in none; `ext`
      in bearer, `ext pair` in passphrase-only).
- [ ] Attended (physical device on firmware 1.3.x, a paired phone): a
      config write with a mobile bearer (`wipe-device` forced past the
      guard in a test build, or the device library's own record) gets
      403, re-confirming the passphrase-only class on 1.3.x; `defrag
      start --mobile` per REQ-TOOL-052; recorded here.
- [x] (rev 1-3 record) test_registry.c `test_auth_classes`,
      `test_registry_complete`, `test_manual_recovery_section`;
      test_tool_auth.c `test_auth_class_guard`; the firmware 1.2.2 read of
      `api_post_system_config` / `api_get_system_reboot` (STEP-M10-050,
      2026-10-09); re-run on SDK 2.0 is part of the rev 4 rework.
