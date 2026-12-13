---
id: REQ-TOOL-028
title: hem-tool init-wizard - attended, prompt-driven device initialisation over the init-device flow
status: draft
priority: should
revision: 10   # 2026-12-13 (REQ-TOOL-020 rev 7, user decision on DECISIONS-TO-CONFIRM item 1: the top page has no line cap): the registry criterion asks for the wizard's top-level line within 80 columns instead of a page of at most 45 lines. Rev 9 = 2026-12-05 (user decision "Refer default in encedo-manager", the disk0 default): the disk0-size question offers init-device's default under REQ-TOOL-021 rev 7 - Encedo Manager's rule, a quarter of the card the status reports in whole GiB, hem-tool's fallback 8388608 when the card size is unknown or under 2 GiB - and its explanation names the rule (the fallback wording corrected the same day after review); for it the wizard reads the status once after the firmware check, so two read-only requests (version, status) precede the typed confirmation instead of one. Meaning change -> draft. Rev 8 = 2026-12-05 (second set of user decisions): (b) the removed flags --passphrase, --master-words, --master-secret-hex get REQ-TOOL-039's removal message (exit 2) on init-wizard too instead of the pointer at init-device; the wizard's own passphrase questions are not the REQ-TOOL-067 prompt (that one never runs here); (c) the disk0-size question's default is init-device's (8388608, the reason recorded in REQ-TOOL-021 rev 6). Meaning change (the refusal text) -> draft. Rev 7 = 2026-12-05: hem-tool 2.0 (SDK 2.0.0-rc1, firmware 1.3.x) - the firmware check before the first question (the one request before the typed confirmation), the three device-policy questions (REQ-TOOL-034), the firmware 1.3.x limits asked locally (six storage modes, disk0 in sectors, user / email / hostname / origin lengths), exit codes as init-device rev 5 plus 15 / 16, the next steps as init-device rev 5 (an intermediate draft of 2026-12-05, never in the repository; now REQ-TOOL-021 rev 6); critique pass the same day: this REQ owns the policy questions (REQ-TOOL-034 no longer restates them), EHEM_MASTER_SECRET_HEX ignored like EHEM_MASTER_WORDS. Meaning change -> draft. Rev 6 = 2026-10-27 (STEP-T1-010): moved from encedo-hem-c-api at 1.2.0, text unchanged. Rev 5 = 2026-10-27 (M12 gate, attended criterion met on v1.2.0-rc4). Rev 3 = 2026-10-19: hostname default my.ence.do. Rev 2 = 2026-10-13: --url / EHEM_URL the only pre-fill
source: user note 2026-10-10 ("initialisation creator"); shape decided by the user 2026-10-12 (a separate wizard command, init-device stays scripted; explained prompts with defaults, passphrase hidden and twice, 24 words generated and the backup confirmed, summary behind a typed confirmation, then the init flow incl. the reboot); user decision 2026-10-19 (hostname default); user decision 2026-12-05 (hem-tool 2.0 on firmware 1.3.x; init-wizard --policy questions; exits 15 / 16); encedo-hem-c-api 2.0.0-rc1 include/ehem/auth.h ehem_init_params (the limits and the policy), include/ehem/system.h ehem_system_check_firmware, ehem_status_info.storage; user decision 2026-12-05 "Refer default in encedo-manager" (the disk0-size default, REQ-TOOL-021 rev 7); REQ-TOOL-021 (the flow it drives), REQ-AUTH-012 (the words), REQ-TEST-007 (attended-only); moved from encedo-hem-c-api by user decision 2026-10-27
depends_on: ["REQ-TOOL-021", "REQ-TOOL-034", "REQ-TOOL-031", "REQ-AUTH-012", "REQ-TEST-007", "REQ-TOOL-020", "REQ-TOOL-039"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#3-the-cli", "ARCHITECTURE.md#4-testing-policy", "ARCHITECTURE.md#7-milestones"]
---

# hem-tool init-wizard

hem-tool SHALL provide `init-wizard`, an interactive command that
collects every `init-device` input through explained prompts and then
runs the **same** init flow as `init-device` (REQ-TOOL-021) -
`init-device` itself stays scripted.

- **Flow:**
  0. the firmware check (REQ-TOOL-031): a device below firmware 1.3.0
     ends the wizard with exit 15 before the first question; when the
     device does not answer, the wizard goes on (the init flow meets the
     failure later); then one status read for the `disk0-size` default
     (the card size; an unreadable status counts as an unknown size).
     These two read-only requests are the only ones before the typed
     confirmation;
  1. intro - what initialisation does, that the device must be
     uninitialised and reached over `http://`, that the master secret and
     the device policy cannot be changed later;
  2. one prompt per `cfg` field with its explanation and the Manager's
     default in brackets, Enter = default (`user` and `email` have no
     default and re-prompt when empty; `hostname` defaults to
     `my.ence.do`, REQ-TOOL-017); the firmware 1.3.x limits are checked as
     the answers come and a wrong answer is asked again: `user` / `email`
     at most 63 bytes, `hostname` at most 55, `origin` at most 127,
     `storage-mode` one of 80, 81, 83, 160, 161, 163 (the six listed with
     their meaning), `disk0-size` a positive number of **sectors**; then
     `ip A.B.C.D/N`, `dnsd`, the three trust booleans, `gen-csr`, `ctx`;
  3. the device policy (the set of REQ-TOOL-034): one yes/no question per
     policy - `raw_ecdh_enabled`, `pubkey_in_search`, `pubkey_in_list` -
     each with its explanation and the "set once, only a wipe changes it"
     note, default **no** (`[y/N]`); the summary lists the chosen set;
  4. the passphrase, **hidden**, typed twice, re-prompted on mismatch;
  5. the master secret: *generate 24 words* (default) or *type an
     existing mnemonic*; generated words are shown **once**, then the
     backup is confirmed by re-typing the words at three randomly chosen
     positions (a wrong word -> the words are shown again, retry);
  6. a summary of every field and the policy set (passphrase masked,
     words not shown) behind a typed confirmation - the hostname, as
     `wipe-device` does - then the init flow, asking whether to reboot now
     when the device requires it (after the post-init disk format,
     REQ-TOOL-021);
  7. the `init-device` result and next steps (as REQ-TOOL-021 rev 6
     prints them).
- **Exit codes:** 0-5 as `init-device` (same verdicts, same mapping, the
  same `conformance/exit-codes.json` 3 text - REQ-TOOL-021);
  **6** = cancelled by the operator at any prompt (no request after the
  firmware check and the status read until the typed confirmation); common: 15 (firmware),
  16 (the device busy or in a state other than "already initialised").
- **No-echo prompt helper:** termios `ECHO` off / `SetConsoleMode`
  without `ENABLE_ECHO_INPUT`, restored on every return path including
  Ctrl-C where the platform allows; when stdin is not a terminal the
  helper reads a plain line (so the unit test can script the dialogue)
  and says so once on stderr.
- **Outside inputs:** `--url` / `EHEM_URL` (and the connection options)
  only; `EHEM_PASSPHRASE`, `EHEM_MASTER_WORDS` and
  `EHEM_MASTER_SECRET_HEX` are ignored with one notice; every init-device
  input flag - `--policy` and `--master-file` included - is refused with
  exit 2 pointing at `init-device`; the flags removed in 2.0.0
  (`--passphrase`, `--master-words`, `--master-secret-hex`) get the
  removal message of REQ-TOOL-039 instead (they exist on no command). The
  passphrase step 4 is the wizard's own dialogue: the general prompt of
  REQ-TOOL-067 never runs for `init-wizard`. The `disk0-size` question
  offers init-device's default computed from the status read of step 0 -
  Encedo Manager's rule (REQ-TOOL-021 "The disk0 default"): a quarter of
  the card in whole GiB, or hem-tool's fallback 8388608 sectors (4 GiB)
  when the card size is unknown or under 2 GiB - and its explanation
  names the rule and the card size the status reported, or the
  fallback.
- **Auth class:** none (the passphrase is input data, REQ-TOOL-021).
- **Attended-only** (REQ-TEST-007): no live test drives the dialogue.

**Rationale:** `init-device` has some twenty flags, a master secret whose
loss is unrecoverable and, on firmware 1.3.x, a device policy that is
fixed at initialisation - a scripted interface for an operator who does
this once. The wizard puts the explanations where the decisions are
made and makes the backup of the 24 words a step that cannot be skipped.
Checking the firmware first spares the operator a full dialogue that
would end in a refusal; it and the status read behind the `disk0-size`
default are read-only and unauthenticated, so the "nothing reaches the
device before the confirmation" promise still holds for every write.

**Acceptance criteria:**
- [ ] Unit (scripted stdin, fake transport): a full run accepting every
      default produces exactly the init POST body that `init-device`
      produces for the equivalent flags (byte compare), the policy
      questions answered with Enter -> no `cfg.policy`; y / n / y -> the
      body of `init-device --policy raw_ecdh_enabled,pubkey_in_list`.
- [ ] Unit: the first request is `GET /api/system/version`; a 1.2.2 reply
      -> exit 15 before any prompt is printed, that one request and no
      other; otherwise the second is `GET /api/system/status`; cancel at
      the summary -> exit 6 with those two requests and no other.
- [ ] Unit: a status without storage entries -> the `disk0-size` question
      offers 8388608 and names hem-tool's fallback (the init
      body then equals init-device's without `--disk0-size`); a status
      reporting a 64 GiB card -> it offers 33554432 (16 GiB) and names
      the quarter rule and the 64 GiB.
- [ ] Unit: the limits re-ask - a 64-byte user, a 56-byte hostname, a
      128-byte origin, storage mode 82, disk0 0 / -1 / abc are each asked
      again, and the run then completes.
- [ ] Unit (carried over from rev 6, re-run on SDK 2.0): passphrase
      mismatch re-prompts; a wrong backup word re-shows the words; typing
      an existing mnemonic skips generation; the hostname prompt reads
      `hostname [my.ence.do]:`; the 24 words appear once and the
      passphrase never; end of input at any prompt -> exit 6.
- [ ] Unit: 409 + an initialised status -> exit 3; 409 + an FLS status ->
      exit 16 (the init-device mapping).
- [ ] Unit: `init-wizard --policy x` and `init-wizard --master-file f`
      -> exit 2 pointing at init-device; `init-wizard --passphrase x` and
      `init-wizard --master-words w` -> exit 2 with the removal message,
      `x` / `w` in no output; with `EHEM_PASSPHRASE` unset the REQ-TOOL-067
      terminal hook is never called.
- [ ] Unit: the no-echo helper's non-tty path reads lines verbatim; on a
      tty the echo state is restored after a normal and an early return
      (carried over; the pseudo-terminal test on Linux).
- [ ] Registry: full per-command help naming the policy questions;
      the wizard's top-level help line within 80 columns (REQ-TOOL-020
      rev 7: no line cap).
- [ ] Attended (REQ-TEST-007, physical device on firmware 1.3.x): the
      wizard end to end on Linux and on Windows, the console echo-off
      behaviour included, then `tls-recover` (subject to REQ-TOOL-021's
      open decision), `status` and a passphrase login; recorded here.
