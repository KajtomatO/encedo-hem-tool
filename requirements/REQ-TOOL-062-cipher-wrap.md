---
id: REQ-TOOL-062
title: hem-tool cipher wrap - RFC 3394 AES key wrap under a stored or ECDH-derived KEK
status: draft
priority: should
revision: 1   # 2026-12-05: drafted for hem-tool 2.0.0 (second set of user decisions, (a))
source: user decision 2026-12-05, second set (a) ("and wrap / unwrap"); encedo-hem-c-api 2.0.0-rc1 include/ehem/crypto.h ehem_wrap (SDK REQ-OPS-009: alg exactly "AES128" / "AES192" / "AES256", NULL = AES256; mode 0 = a stored AES key of EXACTLY the KEK size - else the device's 400; modes 1 / 2 = KEK = HKDF-SHA512(Z, hkdf_salt, "encedo-wrap:v1:aes<bits>:" || hkdf_ctx); iv optional, exactly 8 bytes, default A6A6A6A6A6A6A6A6; msg 1..2048 - whole 8-byte blocks (else 400) and at least 16 bytes (8 -> 406) are the device's checks; the blob is msg_len + 8 bytes); docs/FW-1.3.1-DIFFERENCES.md (the 1.3.1 KEK label; blobs of 1.3.0 / 1.2.2 in modes 1 / 2 do not unwrap)
depends_on: ["REQ-TOOL-056", "REQ-TOOL-059", "REQ-TOOL-018", "REQ-TOOL-019", "REQ-TOOL-020", "REQ-TOOL-031", "REQ-TOOL-032", "REQ-TOOL-033", "REQ-TOOL-037", "REQ-TOOL-039", "REQ-TOOL-040"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#3-the-cli"]
---

# hem-tool cipher wrap - RFC 3394 key wrap with a device KEK

hem-tool SHALL provide a `cipher wrap KID` subcommand that has the device
wrap one piece of key material by RFC 3394 under the stored AES key `KID`,
or under a KEK it derives from an ECDH agreement of the private key `KID`
with one peer, and writes the wrapped blob.

- **Synopsis:** `cipher wrap KID [--alg AES128|AES192|AES256]
  [--peer-kid KID2 | --peer-pub FILE [--hkdf-ctx BYTES] [--salt BYTES]]
  [--iv BYTES] [--in FILE] [--out FILE | --hex | --raw]`.
- **The KEK:** `--alg` names its size (default `AES256`, the device's).
  Stored: an AES key of exactly that size (an AES128 key needs `--alg
  AES128`; another size is the device's 400). ECDH-derived (the peer
  forms of REQ-TOOL-056): HKDF-SHA512 over the shared secret with
  `--salt` (0..128 bytes) and the info `encedo-wrap:v1:aes<bits>:`
  followed by `--hkdf-ctx` (0..128 bytes, not starting `encedo-`) -
  reproducible outside the device; the help shows the formula and that
  blobs wrapped this way by firmware before 1.3.1 do not unwrap.
- **Inputs:** the key material from `--in FILE` or stdin, binary-safe
  (never from the command line - it is secret): 16..2048 bytes in whole
  8-byte blocks, checked before any request (the RFC 3394 alignment);
  `--iv` the 8-byte RFC 3394 initial value (REQ-TOOL-040; default
  A6A6A6A6A6A6A6A6 - the unwrapping side needs the same).
- **Output:** the blob (input + 8 bytes) as padded base64 plus a newline
  (`--hex`: lowercase hex; `--raw`: the bytes alone); `--out FILE` writes
  the raw blob (overwritten). The blob is not secret.
- **Auth:** any bearer; one scope, `keymgmt:use:<KID>`; HTTPS only.
- **Exit codes:** 0 wrapped; 2 usage (a missing or malformed KID / KID2,
  an `--alg` other than the three literals, both peers, `--hkdf-ctx` /
  `--salt` without a peer, an `--hkdf-ctx` starting `encedo-`, an `--iv`
  that is not 8 bytes, an input under 16 bytes, over 2048 bytes or not
  whole 8-byte blocks, a REQ-TOOL-040 refusal, more than one of `--out` /
  `--hex` / `--raw`, an `--out` that cannot be written, an `http://` URL -
  before any request); 1 runtime (a device refusal, a 400 included - the
  message names the likely cause: the KEK key is not AES or not of the
  `--alg` size, or with a peer not an ECDH private key; a key not found,
  naming the KID; the device's 406); 13 / 14 the `--mobile` outcomes; 15
  / 16 the common firmware / device-state codes.

**Rationale:** user decision 2026-12-05 (second set). RFC 3394 is how key
material moves between HSMs, KMSs and PKCS#11 tokens
(CKM_AES_KEY_WRAP): wrapping under a device KEK exports a key to a peer
that shares the KEK or the ECDH-derived KEK, without the material ever
appearing in clear outside a process the operator controls. The input is
secret, so it is read like a plaintext; the blob is not, so its output
follows `sign` / `kdf` (base64 by default). Checking the alignment locally
turns the device's two different refusals (400 / 406) into one clear
usage error.

**Acceptance criteria:**
- [ ] Unit (fake transport; `{"wrapped": ...}` replies as the SDK's
      tests/unit/test_cipher.c wrap cases): `cipher wrap KID` on 16 bytes
      of stdin sends exactly `{kid, msg}`; `--alg AES192 --iv hex:<8 B>`
      adds `alg` and `iv`; `--peer-pub F --hkdf-ctx text:ctx --salt
      text:sa` the `pubkey, hkdf_ctx, hkdf_salt` members in the SDK's
      order; stdout is the base64 of the scripted blob; `--hex`, `--raw`,
      `--out` switch the output.
- [ ] Unit: inputs of 8, 15, 17 and 2056 bytes, `--alg aes256`, `--iv
      hex:00`, `--salt` without a peer -> exit 2 with zero transport
      calls; 16 and 2048 bytes are sent.
- [ ] Unit: 400 -> exit 1 (not 2) with the size hint; 404 -> exit 1
      naming the KID; 406 -> exit 1; 409 -> exit 16; one acquisition.
- [ ] Live (virtual HEM, every policy leg; `EHEMTEST` keys): AES128 /
      AES192 / AES256 KEKs with the matching `--alg` round-trip through
      `cipher unwrap`; mode 2 with a CURVE25519 `ECDH` key and a local
      X25519 peer: the blob equals a local RFC 3394 wrap (python
      `cryptography` aes_key_wrap) under HKDF-SHA512(Z, salt,
      "encedo-wrap:v1:aes256:" || ctx, 32); an AES128 key without `--alg`
      -> exit 1. (The hosted module's earlier `test_wrap_live` failures,
      STEP-M14-070, are re-checked before this criterion is ticked.)
