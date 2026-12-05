---
id: REQ-TOOL-057
title: hem-tool mac gen - HMAC a message with a device key (a stored HMAC key, or an ECDH-derived key)
status: draft
priority: should
revision: 1   # 2026-12-05 round-3 review: the Live criterion split into what the CI `live` suite proves (c/tests/integration, backend-free: device-to-device round trips) and an attended host-reference criterion (a local computation outside the C tests, still open unless evidence is named); 2026-12-05: drafted for hem-tool 2.0.0 (second set of user decisions, (a))
source: user decision 2026-12-05, second set (a) ("mac (HMAC generate / verify)"); encedo-hem-c-api 2.0.0-rc1 include/ehem/crypto.h ehem_hmac (SDK REQ-OPS-005: mode 0 = a stored HMAC key SHA2-256 .. SHA3-512 whose type implies the hash, alg validated then ignored - the SDK advice is NULL; modes 1 / 2 = exactly one peer, ehem_ecdh's forms, the RAW ECDH secret as the HMAC key - firmware 1.3.1 applies no HKDF - alg REQUIRED; msg 1..2048; the MAC 32 / 48 / 64 bytes; every operation failure is the device's 406 - kid not found included -> EHEM_ERR_DEVICE, indistinguishable)
depends_on: ["REQ-TOOL-009", "REQ-TOOL-018", "REQ-TOOL-019", "REQ-TOOL-020", "REQ-TOOL-031", "REQ-TOOL-032", "REQ-TOOL-033", "REQ-TOOL-037", "REQ-TOOL-039", "REQ-TOOL-056"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#3-the-cli"]
---

# hem-tool mac gen - HMAC a message with a device key

hem-tool SHALL provide a `mac gen KID` subcommand that has the device
compute the HMAC of one message under the stored HMAC key `KID`, or under
the shared secret of an ECDH agreement between the private key `KID` and
one peer, and writes the MAC out.

- **Synopsis:** `mac gen KID [--hash H] [--peer-kid KID2 | --peer-pub
  FILE] [--in FILE] [--hex | --raw]`.
- **Stored key** (no peer): `KID` is an HMAC key (`SHA2-256` ..
  `SHA3-512`, REQ-TOOL-027); its type fixes the hash, so `--hash` is
  refused here (exit 2: the device would ignore it).
- **ECDH-derived key** (`--peer-kid KID2` or `--peer-pub FILE`, the forms
  of REQ-TOOL-056): `KID` is an ECDH private key; the device uses the
  raw ECDH shared secret, without HKDF, as the HMAC key; `--hash H` (one
  of the six `SHA2-*` / `SHA3-*` names) is required. The help says that
  this key is the bare shared secret (firmware 1.3.1 behaviour), so a peer
  reproduces it with a plain ECDH.
- **The message:** from `--in FILE` or stdin, binary-safe, 1..2048 bytes.
- **Output:** the MAC (32 / 48 / 64 bytes by the hash) as padded base64
  plus a newline; `--hex` lowercase hex; `--raw` the bytes alone - the
  three forms `mac verify --mac` reads back with `b64:`, `hex:`, `file:`.
  A MAC is not secret.
- **Auth:** any bearer; one scope, `keymgmt:use:<KID>`; HTTPS only.
- **Exit codes:** 0 computed; 2 usage (a missing or malformed KID / KID2,
  both peers, `--hash` without a peer or missing with one, an unknown
  `--hash` literal, an unreadable or empty `--peer-pub` file or one over
  67 bytes, an empty or over-2048-byte message, `--hex` with `--raw`, an
  `http://` URL - before any request); 1 runtime - a device refusal, a
  400 included; the device answers every failure of this operation with
  406 - a key not found, not an HMAC key (an AES or SHA1 key), a peer on
  another curve, a failed agreement alike - so the message lists those
  causes and suggests `keys pub KID`; 13 / 14 the `--mobile` outcomes; 15
  / 16 the common firmware / device-state codes.

**Rationale:** user decision 2026-12-05 (second set). HMAC under a key that
never leaves the device is the common integrity primitive (API request
signing, token MACs, file integrity); the ECDH-derived flow lets two
parties MAC with a key neither stores. The family form `mac gen|verify`
follows `otp code|verify` and `hpke seal|open`. The 406-for-everything
behaviour is the device's; the tool cannot tell the causes apart without
an extra request, so it names them all rather than guess.

**Acceptance criteria:**
- [ ] Unit (fake transport; replies shaped as the SDK's tests/unit/test_hmac.c
      `MAC_RESP`): `mac gen KID` on stdin `abc` sends exactly `{kid,
      msg}` (no `alg`); `--peer-pub F --hash SHA2-512` sends `{kid, msg,
      alg, pubkey}` in the SDK's member order; `--peer-kid KID2 --hash
      SHA3-256` `{kid, msg, alg, ext_kid}`; stdout is the base64 of the
      scripted MAC; `--hex`, `--raw` switch the output.
- [ ] Unit: `--hash SHA2-256` without a peer, a peer without `--hash`,
      both peers, `--hash sha256`, an empty message, a 2049-byte message
      -> exit 2 with zero transport calls.
- [ ] Unit: device 406 -> exit 1 with the cause list; 400 -> exit 1 (not
      2); 409 -> exit 16; one acquisition.
- [ ] Live, CI (`live` job, every policy leg; test_ecdh_mac_live.c): on
      an `EHEMTEST` SHA2-256 key `--raw` is 32 bytes and repeatable and
      `mac verify` accepts it; `mac gen A --peer-kid B --hash SHA2-256`
      equals `mac gen B --peer-kid A`.
- [ ] Live, attended host reference (outside the C suite): with a
      CURVE25519 `ECDH` key and a local X25519 peer (`--peer-pub`, `--hash
      SHA2-256`) the MAC equals HMAC-SHA256(Z, msg) computed locally; an
      AES256 key -> exit 1. Evidence: the round3-ops1 run on the hosted
      virtual HEM (2026-12-05: derived MAC = local HMAC-SHA256(Z, msg),
      AES key -> 1), a one-off python driver.
