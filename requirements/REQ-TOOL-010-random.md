---
id: REQ-TOOL-010
title: hem-tool random - read 1..8192 bytes of the device random generator, no key
status: draft
priority: should
revision: 3   # 2026-12-05: hem-tool 2.0 (SDK 2.0.0-rc1, firmware 1.3.x) - the device random needs no key: the transient EHEMTEST AES key, its create / delete and --kid are REMOVED (a removed flag: part of the 2.0.0 major), N up to 8192 in one request, the exit-codes.json "transient key" entry removed. Meaning change -> draft, section 6.2 impact to run before approval. Rev 2 = 2026-10-27 (STEP-T1-010): moved from encedo-hem-c-api at 1.2.0, text unchanged
source: user decision 2026-07-17 (M6 decomposition addition); user decision 2026-12-05 (scope "Everything bound": "random up to 8192 bytes with --kid removed"); encedo-hem-c-api 2.0.0-rc1 include/ehem/crypto.h ehem_random(ctx, buf, len) ("DEVICE DRBG output ... No key is involved, nothing is created or deleted"; one GET /api/crypto/random/<n> per EHEM_RANDOM_MAX_PER_REQUEST 8192 bytes; any role, no scope - a cached bearer of any scope, else ONE "keymgmt:search" acquisition; TLS only; 409 -> STATE), SDK REQ-OPS-010, docs/API-GUIDE.md "Migrating from 1.x" row "ehem_random()"; hem-tool BACKLOG item 11 ("random is slow"); moved from encedo-hem-c-api (requirements/REQ-TOOL-010-random.md at v1.2.0) by user decision 2026-10-27
depends_on: ["REQ-TOOL-001", "REQ-OPS-002", "REQ-TOOL-031", "REQ-TOOL-032", "REQ-TOOL-033", "REQ-TOOL-039"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#3-the-cli"]
---

# hem-tool random - read 1..8192 bytes of the device random generator, no key

hem-tool SHALL provide a `random N` subcommand that reads N bytes (1..8192)
of the device's random generator with one request and no key, and prints
them on stdout as lowercase hex followed by a newline, or with `--raw` as
the N bytes alone (binary-safe, also on Windows).

- **No key:** the device's random endpoint takes no key; hem-tool creates
  and deletes nothing (the 1.x transient `EHEMTEST hem-tool random` AES
  key is gone). `--kid` is **removed**: `random N --kid K` is exit 2 with
  the line "removed in hem-tool 2.0: the device random needs no key"
  (REQ-TOOL-039), nothing sent.
- **Bounds:** N is a decimal integer 1..8192 (one request); anything else
  is exit 2, nothing sent.
- **What the bytes are** (help text): output of the device's DRBG seeded
  from its TRNG - not raw TRNG samples; the device writes no audit entry.
- **Auth:** any bearer; the device checks no scope - one `keymgmt:search`
  login or push (REQ-TOOL-033). HTTPS only (an `http://` URL is exit 2,
  nothing sent).
- **Exit codes:** 0 printed; 2 usage; 1 runtime (a device / protocol
  failure; a reply of the wrong length prints nothing); 16 the device's
  409 (REQ-TOOL-032); the common 13 / 14 / 15. `conformance/exit-codes.json`
  removes `random`'s "1: also: the transient key could not be removed
  afterwards" (the entry becomes `"random": {}`).

**Rationale:** firmware 1.3.x serves random bytes without a key, and SDK
2.0 dropped the keyed form, so the 1.x create / harvest / delete dance
(three operations, a key left behind when the delete failed, the slow
4096-byte bound - BACKLOG item 11) is no longer needed. One request for
up to 8192 bytes is the device's own maximum. Removing `--kid` is a
removed flag, which the versioning rule (REQ-PKG-003) puts in a major
release - hem-tool 2.0.0; a clear pointer instead of a silent ignore
keeps scripts from believing they still choose the key.

**Acceptance criteria:**
- [ ] Unit (fake transport; the reply of the SDK's
      tests/unit/test_random.c `test_random_one_request`): `random 20`
      sends exactly one `GET /api/crypto/random/20` after the login and
      prints 40 hex characters and a newline; `--raw` writes exactly 20
      bytes; no `keymgmt/create` or `keymgmt/delete` request in any case.
- [ ] Unit: `random 8192` is one request; `random 0`, `random 8193`,
      `random 12x`, `random -1` and `random 16 --kid 00..` (the "removed"
      line) -> exit 2 with zero transport calls; an `http://` URL -> exit
      2 with zero transport calls.
- [ ] Unit (`test_random_session_acquires_search`,
      `test_random_mobile_one_push`): one acquisition, scope
      `keymgmt:search`; with `--mobile` one `ext/request`.
- [ ] Unit (`test_random_statuses`, `test_random_bad_rnd`): 409 -> exit
      16; 500 -> 1; a reply of 19 bytes for 20 -> exit 1 with empty
      stdout.
- [ ] `conformance/exit-codes.json` has `"random": {}`; the C copy passes
      `conformance_sync`.
- [ ] Live (virtual HEM): `random 32` prints 64 hex characters and two
      runs differ; `random 8192 --raw` writes 8192 bytes; `keys list`
      shows no new key afterwards.
