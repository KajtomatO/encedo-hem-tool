---
id: REQ-TOOL-059
title: hem-tool cipher encrypt - AES-CBC / AES-GCM / ChaCha20-Poly1305 encryption with a stored AES key or an ECDH-derived key
status: draft
priority: should
revision: 1   # 2026-12-05 round-3 review: the Live criterion split into what the CI `live` suite proves (c/tests/integration, backend-free: device-to-device round trips) and an attended host-reference criterion (a local computation outside the C tests, still open unless evidence is named); 2026-12-05: drafted for hem-tool 2.0.0 (second set of user decisions, (a))
source: user decision 2026-12-05, second set (a) ("cipher (AES and ChaCha20-Poly1305 encrypt / decrypt, whatever modes the SDK binds)"); encedo-hem-c-api 2.0.0-rc1 include/ehem/crypto.h ehem_encrypt and ehem_derive_args (SDK REQ-OPS-006: exactly the seven literals AES128/192/256-CBC, AES128/192/256-GCM, CHACHA20-POLY1305 - ECB is compiled out of firmware 1.3.x; mode 0 = a stored AES key of EXACTLY the alg's size, ChaCha20 an AES256 key - a mismatch is the device's 400; modes 1 / 2 = HKDF-SHA512(Z, hkdf_salt, "encedo-encrypt:v1:<alg lower>:" || hkdf_ctx); msg 1..2048; aad 1..256, AEAD only; the device generates the IV - 16 B CBC, 12 B GCM / ChaCha - and returns a 16-byte tag for AEAD; CBC is not authenticated)
depends_on: ["REQ-TOOL-009", "REQ-TOOL-018", "REQ-TOOL-019", "REQ-TOOL-020", "REQ-TOOL-031", "REQ-TOOL-032", "REQ-TOOL-033", "REQ-TOOL-037", "REQ-TOOL-039", "REQ-TOOL-040", "REQ-TOOL-056", "REQ-TOOL-061"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#3-the-cli"]
---

# hem-tool cipher encrypt - symmetric encryption with a device key

hem-tool SHALL provide a `cipher encrypt KID` subcommand that has the
device encrypt one message with the selected cipher under the stored AES
key `KID`, or under a key the device derives from an ECDH agreement of
the private key `KID` with one peer, and writes the result as the cipher
envelope of REQ-TOOL-061.

- **Synopsis:** `cipher encrypt KID --alg ALG [--peer-kid KID2 |
  --peer-pub FILE [--hkdf-ctx BYTES] [--salt BYTES]] [--aad BYTES] [--in
  FILE] [--out FILE]`.
- **`--alg`** (required, case-sensitive): `AES128-CBC`, `AES192-CBC`,
  `AES256-CBC`, `AES128-GCM`, `AES192-GCM`, `AES256-GCM`,
  `CHACHA20-POLY1305`; any other spelling is exit 2. The help marks CBC
  **not authenticated** (a modified ciphertext can decrypt to changed data
  without an error) and recommends GCM or ChaCha20-Poly1305.
- **Stored key** (no peer): `KID` is an AES key of exactly the cipher's
  size (`AES128-*` an AES128 key, ..., `CHACHA20-POLY1305` an AES256 key);
  the device refuses another size (400; the message names the rule).
- **ECDH-derived key** (`--peer-kid KID2` or `--peer-pub FILE`, the forms
  of REQ-TOOL-056): `KID` is an ECDH private key; the device derives the
  key as HKDF-SHA512 over the shared secret with `--salt` (0..128 bytes)
  and the info `encedo-encrypt:v1:<alg in lower case>:` followed by
  `--hkdf-ctx` (0..128 bytes, not starting `encedo-`) - reproducible
  outside the device from the same inputs (the help shows the formula).
  `--hkdf-ctx` / `--salt` without a peer are exit 2.
- **Inputs:** the plaintext from `--in FILE` or stdin, binary-safe,
  1..2048 bytes; `--aad` (0..256 bytes, REQ-TOOL-040) with GCM /
  ChaCha20-Poly1305 only - with CBC it is exit 2. The device generates
  the IV; there is no IV option.
- **Output:** the REQ-TOOL-061 envelope (alg, iv, tag for AEAD, ct) on
  stdout or in `--out FILE` (overwritten; not secret). The envelope
  carries no key reference, peer, context, salt or aad: the decrypting
  side supplies them.
- **Auth:** any bearer; one scope, `keymgmt:use:<KID>`; HTTPS only.
- **Exit codes:** 0 encrypted; 2 usage (a missing or malformed KID /
  KID2, a missing or unknown `--alg`, both peers, `--hkdf-ctx` / `--salt`
  without a peer, `--aad` with CBC, a REQ-TOOL-040 refusal, an
  `--hkdf-ctx` starting `encedo-`, an unreadable or empty `--peer-pub`
  file or one over 67 bytes, an empty or over-2048-byte plaintext, an
  `--out` that cannot be written, an `http://` URL - before any request);
  1 runtime (a device refusal, a 400 included - the message names the
  likely cause: the key is not AES, not of the cipher's size, or with a
  peer not an ECDH private key; a key not found, naming the KID; the
  device's 406 - with a peer also a peer key that is missing, lacks ECDH
  or is on another curve); 13 / 14 the `--mobile` outcomes; 15 / 16 the
  common firmware / device-state codes.

**Rationale:** user decision 2026-12-05 (second set): every cipher the SDK
binds. Encrypting under a key that never leaves the device is the HEM's
data-protection use (backups, config secrets, database fields); the
ECDH-derived flow gives two parties a shared data key without a key
transport. One envelope (REQ-TOOL-061) keeps the IV and tag with the
ciphertext so that `cipher decrypt` needs no extra flags for hem-tool's
own output, and its plain base64 lines serve foreign decrypters.

**Acceptance criteria:**
- [ ] Unit (fake transport; replies shaped as the SDK's tests/unit/test_cipher.c
      `AEAD_RESP` / `CBC_RESP`): `cipher encrypt KID --alg AES256-GCM
      --aad text:ab` sends exactly `{kid, msg, alg, aad}`; `--alg
      AES256-CBC` `{kid, msg, alg}`; `--peer-pub F --hkdf-ctx text:ctx
      --salt text:sa` adds `pubkey, hkdf_ctx, hkdf_salt` in the SDK's
      order; stdout is byte-identical to the REQ-TOOL-061 write vector for
      the scripted reply.
- [ ] Unit: every usage case above -> exit 2 with zero transport calls;
      a 2048-byte plaintext, a 256-byte aad and a 128-byte hkdf-ctx are
      sent.
- [ ] Unit: 400 -> exit 1 (not 2) with the size hint; 404 -> exit 1
      naming the KID; 406 -> exit 1; 409 -> exit 16; one acquisition.
- [ ] Live, CI (`live` job, every policy leg; `EHEMTEST` keys;
      test_cipher_live.c): an AES256 key with AES256-GCM (+ `--aad`),
      AES256-CBC and CHACHA20-POLY1305 round-trips through `cipher
      decrypt`; another `--aad` -> exit 3; mode 2 with two SECP256R1 keys
      A, B (`--peer-kid`, `--hkdf-ctx`, `--salt`) decrypts on B with A as
      the peer; another ctx -> exit 3.
- [ ] Live, attended host reference (outside the C suite): AES128 /
      AES192 keys with their CBC and GCM ciphers round-trip; an AES128 key
      with `AES256-GCM` -> exit 1; mode 2 with a CURVE25519 `ECDH` key and
      a local X25519 peer: the envelope decrypts locally under
      HKDF-SHA512(Z, salt, "encedo-encrypt:v1:aes256-gcm:" || ctx). Open
      (no run yet).
