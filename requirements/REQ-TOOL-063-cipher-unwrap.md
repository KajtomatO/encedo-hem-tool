---
id: REQ-TOOL-063
title: hem-tool cipher unwrap - RFC 3394 unwrap with a device KEK; a failed integrity check is exit 3
status: draft
priority: should
revision: 1   # 2026-12-05: drafted for hem-tool 2.0.0 (second set of user decisions, (a))
source: user decision 2026-12-05, second set (a) ("and wrap / unwrap"); encedo-hem-c-api 2.0.0-rc1 include/ehem/crypto.h ehem_unwrap (SDK REQ-OPS-009: the wrap KEK selection; msg 1..EHEM_UNWRAP_MSG_MAX 2064 - whole 8-byte blocks (else 400, before the key lookup) and at least 24 bytes (shorter -> 406) are the device's checks; the RFC 3394 integrity register: a wrong KEK, alg, iv, peer, hkdf_ctx, hkdf_salt or a modified blob is the device's 406 -> EHEM_ERR_DEVICE; the output zeroized on free)
depends_on: ["REQ-TOOL-062", "REQ-TOOL-018", "REQ-TOOL-019", "REQ-TOOL-020", "REQ-TOOL-031", "REQ-TOOL-032", "REQ-TOOL-033", "REQ-TOOL-037", "REQ-TOOL-038", "REQ-TOOL-039", "REQ-TOOL-040"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#3-the-cli"]
---

# hem-tool cipher unwrap - RFC 3394 unwrap with a device KEK

hem-tool SHALL provide a `cipher unwrap KID` subcommand that has the device
unwrap one RFC 3394 blob under the KEK selection of `cipher wrap`
(REQ-TOOL-062) and writes the unwrapped key material as a secret output.

- **Synopsis:** `cipher unwrap KID [--alg AES128|AES192|AES256]
  [--peer-kid KID2 | --peer-pub FILE [--hkdf-ctx BYTES] [--salt BYTES]]
  [--iv BYTES] [--in FILE] [--out FILE | --hex | --raw]`.
- **The blob:** from `--in FILE` or stdin, in either form `cipher wrap`
  writes: an input whose length is a multiple of 8 is the raw blob (what
  `--raw` / `--out` write); any other input is read as the base64 line
  wrap prints by default (strict padded base64, one final LF or CRLF
  allowed - with its line end that line's length is never a multiple of
  8; the help says to keep it). Decoded: 24..2064 bytes in whole 8-byte
  blocks, checked before any request.
- **The KEK, `--alg`, the peer, `--hkdf-ctx`, `--salt`, `--iv`:** as
  `cipher wrap`; all must be the wrapping side's.
- **Output:** the key material (blob - 8 bytes), a secret output
  (REQ-TOOL-038): padded base64 plus a newline by default, `--hex`,
  `--raw`, or a new owner-only `--out FILE` (raw); the warning on a
  terminal.
- **Failed unwrap:** the device's 406 - the RFC 3394 integrity check
  failed (another KEK, `--alg`, `--iv`, peer, `--hkdf-ctx` or `--salt`, a
  modified blob; with a peer also a peer key that is missing, lacks ECDH
  or is on another curve) - is exit 3 naming those causes.
- **Auth:** any bearer; one scope, `keymgmt:use:<KID>`; HTTPS only.
- **Exit codes:** 0 unwrapped; 3 the integrity check failed (406); 2 usage
  (`cipher wrap`'s cases for the key flow and `--iv`, a blob that is
  neither form, decoded under 24 or over 2064 bytes or not whole 8-byte
  blocks, more than one of `--out` / `--hex` / `--raw`, an existing
  `--out` path, an `http://` URL - before any request); 1 runtime (a
  device refusal, a 400 included, as for `cipher wrap`; a key not found,
  naming the KID); 13 / 14 the `--mobile` outcomes; 15 / 16 the common
  firmware / device-state codes.

**Rationale:** the inverse of `cipher wrap`. The unwrapped bytes are key
material, hence the secret output. Taking both of wrap's output forms by
length - a raw RFC 3394 blob is always whole 8-byte blocks, wrap's text
line never is - lets `cipher wrap | cipher unwrap` and `--out` / `--in`
files both work without a format flag and without guessing. Exit 3 is the
cryptographic "no", as for `cipher decrypt`.

**Acceptance criteria:**
- [ ] Unit (fake transport; `{"unwrapped": ...}` replies as the SDK's
      tests/unit/test_cipher.c `test_unwrap_derived_body`): a 24-byte raw
      blob on stdin and the same blob as wrap's base64 line each send
      exactly `{kid, msg}`; `--alg AES192` adds `alg`; the derived flow and
      `--iv` add their members in the SDK's order; the output follows the
      REQ-TOOL-038 criteria.
- [ ] Unit: 406 -> exit 3 with the message; 400 -> exit 1 (not 2); 404 ->
      exit 1 naming the KID; 409 -> exit 16; one acquisition.
- [ ] Unit: a raw blob of 16 or 2072 bytes, a base64 line decoding to 20
      or to 23 bytes, text that is not strict base64 -> exit 2 with zero
      transport calls; wrap's line with CRLF is accepted.
- [ ] Live (virtual HEM, every policy leg): the round trips of
      REQ-TOOL-062 give back the input bytes; another `--hkdf-ctx`, `--iv`
      or `--alg`, or one flipped blob byte -> exit 3; a blob wrapped
      locally under the derived KEK unwraps to the local input.
