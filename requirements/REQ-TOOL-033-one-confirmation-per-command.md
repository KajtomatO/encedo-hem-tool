---
id: REQ-TOOL-033
title: One credential acquisition per command - one login, or one phone push under --mobile
status: draft
priority: should
revision: 2   # 2026-12-05 doc check: the REQ-TOOL-018 cross-reference corrected to rev 6 (the revision in workplan/T2-proposal/revised/); wording only. Rev 1 = 2026-12-05: drafted for hem-tool 2.0 (SDK 2.0.0-rc1); critique pass the same day: one keys update set chosen, language-neutral wording; replaces the "one push per scope" bullet of REQ-TOOL-018 (revised to rev 6 alongside)
source: user decision 2026-12-05 (scope "Everything bound": "one --mobile push per command (ehem_auth_prefetch scope sets)"); encedo-hem-c-api 2.0.0-rc1 include/ehem/auth.h ehem_auth_prefetch and "Scopes" (SDK REQ-AUTH-013 / REQ-AUTH-014: firmware 1.3.x matches scopes exactly, one token carries up to 8 values, one acquisition = one login or one push, confirm_notice called once with the set string), docs/API-GUIDE.md "Authentication: passphrase and mobile", "Scopes" and the "Fewer logins and pushes" row of "Migrating from 1.x"
depends_on: ["REQ-TOOL-018"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#3-the-cli"]
---

# One credential acquisition per command - one login, or one phone push under --mobile

Every hem-tool command SHALL obtain all the bearer scopes one run needs
with at most one credential acquisition - one passphrase login, or under
`--mobile` one phone confirmation - by requesting a command's scopes as
one scope set before its first authenticated request whenever it needs
more than one scope.

- **The set is the run's, from its arguments:** the scopes of the calls
  the run will make given its options and positional arguments, known
  before any authenticated request (a KID argument gives
  `keymgmt:use:<KID>`). A single-scope command needs no set; acquiring
  its one scope on first use is already one login or one push. Today's
  multi-scope commands and their sets (firmware 1.3.x exact scopes):

  | command | scope set |
  |---|---|
  | `keys rm` | `keymgmt:list keymgmt:del` (`--dry-run`: `keymgmt:list` only) |
  | `keys update KID` | `keymgmt:use:<KID> keymgmt:upd` (it reads the one record with a get, which carries the label, type and descr the protected-key classifier needs - REQ-TOOL-011) |
  | `ext pair` (passphrase only) | `system:config auth:ext:pair` |
  | the new two-key commands (X-Wing, HPKE with a second key, KDF / OTP flows that read a key first) | named by their own REQs, at most 8 values |

  Single-scope examples: `keys list` / `--pubkey` `keymgmt:list`; `keys
  pub` / `sign` `keymgmt:use:<KID>`; `keys gen` `keymgmt:gen` (its record
  comes back with the create); `logs *` `logger:get`; `selftest`,
  `reboot`, `wipe-device`, `cert-install`, `tls-recover`, `recovery`
  `system:config`; `ext list` `keymgmt:search`; `random` any bearer.
- **Exceptions** (a second acquisition is allowed): the device has
  invalidated the tokens (a reboot, a wipe, a key-storage reclaim -
  every reboot ends every token on firmware 1.3.x); the bearer expired
  during the run (a mobile bearer lives as long as the phone's authreply
  says, 15 min from the Encedo app); the SDK's one re-acquisition after a
  401; `ext login`, whose push with the operator's `--scope` (one value or
  a set of up to 8) is the command's purpose.
- **Order:** local validation, the firmware check (REQ-TOOL-031) and
  the unauthenticated steps of a command come first, so a usage error or
  an unsupported device never costs a push; the set is requested
  immediately before the first authenticated request.
- **Outcomes:** a rejected / unanswered set exits 14 / 13 (REQ-TOOL-018),
  a state refusal of the login 16 (REQ-TOOL-032), as for any
  acquisition.
- **Notice:** under `--mobile` the one `mobile: push sent - approve
  "<scope set>" on your phone (waiting up to N s)` line names the whole
  set.
- **Help:** the shared `--mobile` option text says one push per command;
  no per-command page warns of several pushes any more.

**Rationale:** firmware 1.3.x matches scopes exactly, so a command that
lists and then deletes, or reads a record and then updates it, needs two
scopes, and with the SDK's lazy acquisition that is two pushes to
approve on the phone (or two 600 000-round passphrase logins, each with
the device's >= 500 ms reply padding). A scope set, which the device
issues as one token, turns that into one approval that shows the user
everything the command will do. The user chose one push per command
(2026-12-05).

**Acceptance criteria:**
- [ ] Unit (scripted broker + fake transport, the shape of the SDK's
      tests/unit/test_mobile.c `test_prefetch_set_one_push`): `keys rm
      --all --mobile --yes` over a two-key repository sends exactly one
      `ext/request` whose scope is the JSON array
      `["keymgmt:list","keymgmt:del"]`, one push is announced naming
      `keymgmt:list keymgmt:del`, then the list and both deletes run with
      no further `ext/request`; exit 0.
- [ ] Unit (passphrase mode, the shape of the SDK's tests/unit/test_auth.c
      `test_prefetch_set_one_login`): `keys rm --label-prefix X --yes`
      performs one challenge GET and one token POST whose `scope` claim is
      the two-value array; `keys update KID --label L` the same with
      `["keymgmt:use:<KID>","keymgmt:upd"]`, then one `keymgmt/get` and
      one `keymgmt/update` on that bearer.
- [ ] Unit: `keys rm --dry-run` requests `keymgmt:list` only; `keys list`,
      `sign`, `logs list` make exactly the one lazy acquisition they made
      before (no prefetch request).
- [ ] Unit: `keys rm --mobile` with an invalid argument (no selection) and
      against a firmware-1.2.2 version reply sends no `ext/request` (exit 2
      / exit 15).
- [ ] Unit: the set rejected on the phone -> exit 14, unanswered -> exit 13,
      with no operation request sent.
- [ ] Unit: `ext pair` (passphrase) logs in once for `system:config
      auth:ext:pair` and reads the config and pairs with that one bearer.
- [ ] Registry: the shared `--mobile` text states one push per command
      (test_registry).
- [ ] Attended (physical device, paired phone, firmware 1.3.x): `keys rm
      --label-prefix EHEMTEST --mobile` with two matching keys asks once on
      the phone, the push listing both scopes; recorded here.
