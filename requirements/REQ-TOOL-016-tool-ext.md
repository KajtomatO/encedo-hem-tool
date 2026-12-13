---
id: REQ-TOOL-016
title: hem-tool ext family - pair (terminal QR), list, login
status: draft
priority: should
revision: 8   # T2 proposal re-check against the final code (2026-12-05): the `ext pair` synopsis corrected to the options it has (`--no-qr`, `--notify-url URL`); `--label-note` was a slip carried from rev 7 - no such option exists in 1.x or 2.0. 2026-12-05: hem-tool 2.0 (SDK 2.0.0-rc1, firmware 1.3.x) - ext pair: one passphrase login for the set system:config auth:ext:pair (REQ-TOOL-033), exit 4 re-keyed from the device's 406 to its 409 (already paired, storage full or not ready, busy - the exception REQ-TOOL-032 names), a 400 / 500 on the validation points at a stray pairing record; ext list marks through the REQ-TOOL-005 rev 3 classifier (every EXTAID record is protected); ext login --scope takes one value or a set of up to 8 (the firmware's grammar checked before the push, REQ-TOOL-037). Meaning change -> draft, section 6.2 impact to run before approval. Rev 7 = 2026-10-27 (STEP-T1-060): the QR-encoder bullet split into the shared rule and a C-only sentence. Rev 6 = 2026-10-27 (STEP-T1-010): moved from encedo-hem-c-api at 1.2.0. Rev 5 = re-verified at the M12 gate. Rev 4 = the Windows console QR. Rev 3 = the QR payload from ehem_ext_qr_payload(). Rev 2 = the M8-080 attended record
source: user decision 2026-07-22 (M8 decomposition; "Add QR code generation to hem-tool"); user decision 2026-12-05 (hem-tool 2.0 on firmware 1.3.x; one --mobile push per command; exit 16 with the ext pair exception); hem-api-tester test_5.php QR payload; REQ-TOOL-012 family-in-one-REQ precedent; user bug reports 2026-10-20 (rc2: the new Encedo Auth app refuses the QR; rc3: Windows QR mojibake); encedo-hem-c-api 2.0.0-rc1 include/ehem/auth.h ehem_ext_validate outcomes ("409 this authenticator key is already paired, the key storage is full or not ready, or the device is busy / not initialised / in a self-test failure state -> EHEM_ERR_STATE (no key is created)"; "406 storing the authenticator key failed"; "400 the reply was rejected ... the pairing then exists without an audit record ... remove the stray pairing"; "500 the key may already be stored"; "There is no pairing cap here ... only the first 8 pairings are offered at login"), ehem_ext_confirm_begin / ehem_auth_prefetch (one value or a set of up to 8 space-separated exact scopes, a grammar fault EHEM_ERR_ARG before any I/O), the pairing trio's sub="U" rule; moved from encedo-hem-c-api (requirements/REQ-TOOL-016-tool-ext.md at v1.2.0) by user decision 2026-10-27
depends_on: ["REQ-AUTH-006", "REQ-AUTH-008", "REQ-AUTH-009", "REQ-AUTH-010", "REQ-KEY-001", "REQ-TOOL-005", "REQ-TOOL-018", "REQ-TOOL-031", "REQ-TOOL-033", "REQ-TOOL-037"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#3-the-cli"]
---

# hem-tool ext family - pair (terminal QR), list, login

hem-tool SHALL provide an `ext` subcommand family - `ext pair`, `ext
list`, `ext login` - making the device's external-authenticator surface
drivable by hand, including rendering the pairing QR code directly in the
terminal.

- **`ext pair [--no-qr] [--notify-url URL]`** (passphrase only, REQ-TOOL-018):
  orchestrates registration end to end - one passphrase login for the
  scope set `system:config auth:ext:pair` (REQ-TOOL-033), the device eid
  from the configuration, broker `session`, the pairing init, broker
  `register/init`, the QR payload composed by the device library
  (`{link, hash, user, email, hostname}` in the Manager's order, `hash` =
  base64(SHA-256(request)); the tool composes nothing itself), **rendered
  as a QR code in the terminal** (UTF-8 half-block cells; on a Windows
  console the same rows as UTF-16 through the console API; a file or pipe
  gets the bytes; `--no-qr` prints the JSON payload only), poll
  `register/check` (bounded, about 60 s), the validation, broker
  `register/finalise`, then the new `kid` and label.
  - **Exit codes:** 0 paired; **3** the QR was not scanned in time;
    **4** the device refused the pairing - its 409: this authenticator is
    already paired, the key storage is full or not ready, or the device is
    busy (the device does not tell them apart; the message lists them) -
    the exception to exit 16 that REQ-TOOL-032 names; 1 the validation's
    406 (storing failed), 400 (the reply was rejected) or 500 (the key may
    be stored) - for 400 / 500 with the line `a stray pairing record may
    exist - check hem-tool ext list and remove it with hem-tool keys rm`;
    any other 409 (the login, the configuration read) 16; the common 2 /
    13 / 14 / 15. `conformance/exit-codes.json`: `"ext pair"` 4 becomes
    "the device refused the pairing (409: already paired, storage full or
    not ready, busy)".
- **QR encoder:** the QR is encoded locally, by code that is part of the
  tool - NOT by any web service (the hem-api-tester's quickchart.io
  approach ships `user` / `email` / `hostname` to a third party and is
  rejected). *C implementation:* a vendored single-file MIT encoder
  (Project Nayuki `qrcodegen`, C port) under `c/src/vendor/qrcodegen/` -
  verbatim upstream plus a provenance note, compiled into hem-tool-core
  only.
- **`ext list`:** the keys whose descr starts with `EXTAID` (the device's
  pairing records): kid, label, and the pid (base64 of the 32-byte descr
  suffix); every one is marked `[PROTECTED]` by the REQ-TOOL-005
  classifier (an `EXTAID` descr is protected whatever its label). A note
  says the device offers only the first 8 pairings at a mobile login when
  more are listed. Unpairing stays `keys rm` (protected ritual included)
  - no `ext rm`.
- **`ext login [--scope S] [--timeout SEC] [--note S]`:** the blocking
  mobile flow - one push for `S` (default `system:config`), which is one
  exact scope or a set of up to 8 space-separated exact scopes in the
  firmware's grammar (a scope outside the grammar, a ninth value or a
  repeated one -> exit 2 before the push, REQ-TOOL-037), then one
  authenticated call with the minted bearer, then the outcome. Exit
  codes: 0 approved (+ a configuration summary when `system:config` is in
  the set); **3** not answered in time; **4** rejected on the phone; **5**
  no paired authenticator (the optional pre-check); the common 1 / 2 /
  15 / 16.
- All subcommands use the public device-library API only; broker access
  goes through its client.

**Rationale:** the tool is the living documentation of the pairing flow
and the vehicle for the attended pairing runs: `ext pair` + a phone is how
the user actually onboards, and `ext login`'s exit codes let a transcript
prove "rejected" against "timeout" end to end. Firmware 1.3.x moved "already
paired" from 406 to 409 and gave 406 its storage-failure meaning, so exit
4 follows the cause, not the number; a 400 can leave a pairing behind,
which only the operator can clean up. Exact scope matching makes a
multi-scope `ext pair` cost two passphrase logins unless the scopes are
requested as one set.

**Acceptance criteria:**
- [ ] Unit (tests/unit/test_ext_tool.c on SDK 2.0, the validation
      statuses of the SDK's tests/unit/test_ext.c
      `test_validate_406_and_args`): the pair happy path performs ONE
      challenge GET + token POST whose scope claim is
      `["system:config","auth:ext:pair"]` and hits the legs in order; a
      409 on `POST /api/auth/ext/validate` -> exit 4 with the three causes
      in the message; 406 -> 1; 400 and 500 -> 1 with the stray-pairing
      line; a 409 on the login -> 16; scan timeout -> 3.
- [ ] Unit: `ext list` over a page with an `EXTAID` record labelled
      `Desk token` (no phone suffix) marks it `[PROTECTED]`; nine records
      print the first-8 note.
- [ ] Unit (the SDK's tests/unit/test_ext.c `test_request_scope_set_array`,
      tests/unit/test_confirm.c `test_begin_invalid_scope_no_leg`): `ext
      login --scope "keymgmt:list keymgmt:del"` sends one `ext/request`
      whose scope is the two-value array; `--scope "a b c d e f g h i"` (9
      values) and `--scope "keymgmt:list  keymgmt:del"` (a double space)
      -> exit 2 with no broker or device request.
- [ ] `conformance/exit-codes.json` carries the 409 text of `ext pair` 4;
      the C copy passes `conformance_sync`.
- [ ] Attended (physical device on firmware 1.3.x, the Encedo HEM Auth
      app): `ext pair` from the terminal QR completes; a second pairing of
      the same phone -> exit 4; `ext list` shows the pairing `[PROTECTED]`;
      `ext login` approve / reject / timeout -> 0 / 4 / 3; recorded here
      (the virtual HEM has no broker-side phone).
- [x] (rev 1-7 record, firmware 1.2.2) unit test_ext_tool.c (legs, scan
      timeout, the 406 code of 1.x, the EXTAID filter, login outcomes,
      the `--no-qr` payload of the SDK), the QR module tests, the attended
      runs of 2026-08-05 (STEP-M8-080), 2026-10-20 (rc3, Linux) and
      2026-10-27 (rc4, Windows console: "Ext pair works on windows",
      Samsung SM-S938B (Android), kid 3dff0e4888f77b1e14e6812c17dbc4ce,
      [PROTECTED]); re-run on SDK 2.0 is part of the rev 8 rework.
