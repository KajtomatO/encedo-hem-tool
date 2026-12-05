---
id: REQ-TOOL-018
title: hem-tool --mobile - mobile auth for every bearer-needing subcommand
status: draft
priority: should
revision: 6   # 2026-12-05 (second set of user decisions, (b)): the `--mobile` + explicit `--passphrase` usage error is gone with the flag (REQ-TOOL-020 rev 6 refuses `--passphrase` on its own); `--mobile` also suppresses the passphrase prompt (REQ-TOOL-067); the second-set commands (verify, ecdh, mac, cipher, attest, keys import) are bearer commands and take `--mobile`. Meaning change -> draft. Rev 5 = 2026-12-05: hem-tool 2.0 (SDK 2.0.0-rc1, firmware 1.3.x) - the "one push per scope" bullet is replaced by REQ-TOOL-033 (one push per command, scope sets); the push notice names the set; the passphrase-only facts re-sourced to firmware 1.3.x (SDK 2.0 headers); state refusals of the login exit 16 (REQ-TOOL-032); critique pass the same day: the pushes-per-command rule referenced, not restated - the rev 1-4 rule "one push per scope; a multi-scope command may push more than once" is withdrawn because firmware 1.3.x matches scopes exactly. Meaning change -> draft. Rev 4 = 2026-10-27 (STEP-T1-010): moved from encedo-hem-c-api at 1.2.0, text unchanged. Rev 3 = STEP-M9-057 push notices; rev 2 = STEP-M9-020 no-pairing rework + exit codes 13/14
source: user decision 2026-08-06 (M9 scope reshape; the name "--mobile" to match ehem_login_mobile and HEM-CFG-3 `auth = passphrase | mobile`); rev 2 = user decision 2026-08-06 ("timeout + hint"); rev 3 = user request 2026-08-06 (push notices); rev 5 = user decision 2026-12-05 ("one --mobile push per command (ehem_auth_prefetch scope sets)"); encedo-hem-c-api 2.0.0-rc1 include/ehem/auth.h ehem_login_mobile ("one push per acquisition ... the minted bearers carry the authenticator kid as `sub`, so the pairing endpoints (which demand sub="U") reject them") and include/ehem/system.h ehem_system_wipeout ("the firmware also demands a passphrase or master session (token sub "U" or "M"): a mobile or authenticator session is refused with 403"); moved from encedo-hem-c-api (requirements/REQ-TOOL-018-mobile-auth-flag.md at v1.2.0) by user decision 2026-10-27
depends_on: ["REQ-AUTH-006", "REQ-AUTH-010", "REQ-TOOL-016"]   # unchanged (REQ-TOOL-067 depends on this one); REQ-TOOL-033 depends on this one (no cycle)
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#3-the-cli", "ARCHITECTURE.md#7-milestones"]
---

# hem-tool --mobile - mobile auth for every bearer-needing subcommand

Every hem-tool subcommand that needs a bearer token SHALL accept a
global `--mobile` flag selecting mobile push confirmation
(`ehem_login_mobile`) instead of passphrase login.

- **One login chokepoint:** one shared helper selects the auth mode;
  every subcommand routes through it, so `--mobile` (and any future auth
  mode) lands in exactly one place.
- **Precedence:** `--mobile` overrides an `EHEM_PASSPHRASE` from the
  environment (hem.env is commonly auto-sourced) and is never combined
  with the passphrase prompt (REQ-TOOL-067: no question under
  `--mobile`). There is no passphrase flag to conflict with (`--passphrase`
  was removed in 2.0.0, REQ-TOOL-020).
- **Passphrase-only commands** (the registry's auth class, enforced
  before any traffic, REQ-TOOL-019): `ext pair` - firmware 1.3.x demands
  token `sub="U"` for the pairing endpoints and a mobile bearer carries
  `sub=<authenticator kid>`; `wipe-device`, `cert-install`,
  `tls-recover`, `recovery` - their config writes (`POST
  /api/system/config`) demand `sub` U or M, a mobile session gets 403.
  These refuse `--mobile` up front with the reason (exit 2). No-auth
  commands (`status`, `checkin`, `init-device`, `init-wizard`, `keys
  types`) ignore the flag.
- **Confirmation semantics:** `--timeout SEC` maps to
  `ehem_options.confirm_timeout_ms` (default 60 s); rejected-on-phone and
  timeout produce distinct tool-wide exits on every subcommand - **13 =
  timeout, 14 = rejected** (above every per-command vocabulary; `ext
  login` keeps its older documented 3/4/5). **Nothing-paired is NOT
  separately detectable in pure mobile mode** - the push goes to nobody
  and the confirm expires - so it surfaces as the timeout exit whose
  message hints at `hem-tool ext list` (user decision 2026-08-06: "timeout
  + hint", no per-command pre-check). A login the device refuses for its
  state (not initialised, busy) is exit 16 (REQ-TOOL-032).
- **Pushes per command (rev 5):** see REQ-TOOL-033.
- **Push notices:** under `--mobile` the tool announces EVERY push on
  stderr - `mobile: push sent - approve "<scope or scope set>" on your
  phone (waiting up to N s)` - one line per acquisition. `ext login`
  keeps its own richer push line.

**Rationale:** with a phone paired, no command should force the
passphrase onto a command line - HEM-CFG-3's `auth = passphrase |
mobile` made real in the reference consumer (user request 2026-08-06).
Rev 5 follows the firmware 1.3.x scope model: exact scopes and scope
sets, so the phone is asked once per command and the push shows
everything the command will do.

**Acceptance criteria:**
- [x] Unit (scripted broker / fake transport per the test_ext_tool.c
      pattern): the shared helper routes passphrase vs mobile (both lazy,
      zero traffic); missing credentials -> usage naming `--mobile`; `ext
      pair --mobile` -> the sub="U" error with zero traffic; approve /
      reject (14) / timeout (13, with the `ext list` hint) proven on `keys
      list --mobile` against a scripted broker, with mobile outranking an
      environment-style passphrase. - tests/unit/test_tool_auth.c
      (2026-08-06, 1.x); re-run on SDK 2.0 is part of the rev 5 rework.
- [x] All bearer-needing subcommands accept `--mobile`; grep shows ZERO
      `ehem_login(` call sites outside the chokepoint (2026-08-06, 1.x).
- [x] Live (ATTENDED, M9-060 gate, 2026-08-06, real phone, firmware
      1.2.2): `keys list --mobile` approved -> push notice + listing, exit
      0; a second run rejected on the phone -> exit 14.
- [ ] Rev 5: the passphrase-only set refuses `--mobile` with exit 2 and
      zero traffic for `ext pair`, `wipe-device`, `cert-install`,
      `tls-recover`, `recovery` (test_tool_auth.c
      `test_auth_class_guard`, re-run on SDK 2.0).
- [ ] Rev 5: the push notice of a scope set names the whole set on one
      line (unit; REQ-TOOL-033's `keys rm` case).
- [ ] Rev 5: a mobile login refused with 409 (uninitialised device) exits
      16 (unit).
- [ ] Rev 6: `keys list --mobile` with `EHEM_PASSPHRASE` unset asks no
      passphrase (the REQ-TOOL-067 terminal hook not called); each
      second-set command (`verify`, `ecdh`, `mac gen` / `verify`, `cipher
      *`, `attest show` / `token`, `keys import`) accepts `--mobile` and
      costs one confirmation (unit, acquisition counter).
- [ ] Rev 5 attended (physical device on firmware 1.3.x, paired phone):
      `keys list --mobile` approved -> exit 0; rejected -> exit 14;
      unanswered -> exit 13 with the `ext list` hint; recorded here (the
      virtual HEM has no broker-side phone).
