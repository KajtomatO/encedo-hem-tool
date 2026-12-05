---
id: REQ-TOOL-060
title: hem-tool cipher decrypt - decrypt a cipher envelope or foreign parts with a device key; a failed authentication is exit 3
status: draft
priority: should
revision: 1   # 2026-12-05: drafted for hem-tool 2.0.0 (second set of user decisions, (a))
source: user decision 2026-12-05, second set (a) ("cipher ... encrypt / decrypt"); encedo-hem-c-api 2.0.0-rc1 include/ehem/crypto.h ehem_decrypt (SDK REQ-OPS-006: ehem_encrypt's key flows and seven selectors; ct 1..EHEM_CIPHER_CT_MAX 2064, CBC a multiple of 16; iv REQUIRED - CBC 16, GCM 12 or 16, ChaCha 12; tag exactly 16 for AEAD, none for CBC; an AEAD authentication failure and a CBC padding failure are the device's 406 -> EHEM_ERR_DEVICE; CBC has no integrity; a zero-length plaintext is legal; in modes 1/2 a failed load of the own key is 400)
depends_on: ["REQ-TOOL-059", "REQ-TOOL-061", "REQ-TOOL-018", "REQ-TOOL-019", "REQ-TOOL-020", "REQ-TOOL-031", "REQ-TOOL-032", "REQ-TOOL-033", "REQ-TOOL-037", "REQ-TOOL-038", "REQ-TOOL-039", "REQ-TOOL-040"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#3-the-cli"]
---

# hem-tool cipher decrypt - decrypt with a device key

hem-tool SHALL provide a `cipher decrypt KID` subcommand that has the
device decrypt one ciphertext - a REQ-TOOL-061 envelope, or the parts a
foreign encrypter produced - with the key flow of `cipher encrypt`
(REQ-TOOL-059) and writes the plaintext as a secret output.

- **Synopsis:** `cipher decrypt KID [--in FILE | --alg ALG --iv BYTES
  [--tag BYTES] --ct FILE] [--peer-kid KID2 | --peer-pub FILE [--hkdf-ctx
  BYTES] [--salt BYTES]] [--aad BYTES] [--out FILE]`.
- **The ciphertext:** by default the envelope from `--in FILE` or stdin
  (its `alg`, `iv`, `tag`, `ct`; `--alg` / `--iv` / `--tag` beside an
  envelope are exit 2). Or the raw parts: `--ct FILE` (the raw ciphertext
  bytes, 1..2064, for CBC a multiple of 16), `--alg`, `--iv` (CBC 16
  bytes; GCM 12, or 16 for ciphertexts of older firmware and other
  implementations; ChaCha20-Poly1305 12) and `--tag` (16 bytes, required
  for GCM / ChaCha20-Poly1305, refused for CBC) - REQ-TOOL-040 values.
- **The key:** stored or ECDH-derived exactly as for `cipher encrypt`;
  the peer, `--hkdf-ctx`, `--salt` and `--aad` must be the encrypting
  side's.
- **Output:** the plaintext bytes, a secret output (REQ-TOOL-038): stdout
  (the warning on a terminal) or a new owner-only `--out FILE`. An empty
  plaintext (a CBC ciphertext of one padding block) is exit 0 with no
  bytes.
- **Failed decryption:** the device's 406 - an AEAD tag that does not
  verify (wrong key, peer, context, salt, iv, tag, aad, or modified
  data), a CBC padding that does not check out - is exit 3: `the
  ciphertext did not decrypt: the key, peer, --hkdf-ctx / --salt, iv, tag,
  aad or the data differ from the encrypting side`. The help says that a
  CBC ciphertext can be modified without exit 3 (no integrity).
- **Auth:** any bearer; one scope, `keymgmt:use:<KID>`; HTTPS only.
- **Exit codes:** 0 decrypted; 3 did not decrypt (406); 2 usage (`cipher
  encrypt`'s key-flow cases, an envelope refused by REQ-TOOL-061, raw
  parts incomplete or mixed with an envelope, an iv or tag of a length
  the cipher does not take, a CBC ct that is not whole 16-byte blocks, a
  ct over 2064 bytes, `--aad` with CBC, an existing `--out` path, an
  `http://` URL - before any request); 1 runtime (a device refusal, a 400
  included - the message names the likely cause as for `cipher
  encrypt`; a key not found, naming the KID); 13 / 14 the `--mobile`
  outcomes; 15 / 16 the common firmware / device-state codes.

**Rationale:** the decrypt half of user decision 2026-12-05 (second set).
The plaintext is the secret the device protected, so it gets the secret
output discipline of `hpke open`; exit 3 for the authentication failure
follows `hpke open` (the device's 406 means "did not open" there too).
Raw parts let the device decrypt AES-GCM / ChaCha20-Poly1305 data from
other libraries under a derived key both sides compute.

**Acceptance criteria:**
- [ ] Unit (fake transport; replies `{"plaintext": ...}` as the SDK's
      tests/unit/test_cipher.c decrypt cases): an AES256-GCM envelope with
      `--aad text:ab` sends exactly `{kid, msg, alg, iv, tag, aad}`; a CBC
      envelope `{kid, msg, alg, iv}`; the raw parts `--alg AES128-GCM --iv
      hex:<16 B> --tag hex:<16 B> --ct F` the same members; the plaintext
      reaches stdout / a new 0600 `--out` file (REQ-TOOL-038 criteria).
- [ ] Unit: 406 -> exit 3 with the message; 400 -> exit 1 (not 2); 404 ->
      exit 1 naming the KID; 409 -> exit 16; one acquisition.
- [ ] Unit: every usage case above -> exit 2 with zero transport calls.
- [ ] Live (virtual HEM, every policy leg): the encrypt round trips of
      REQ-TOOL-059; one flipped ct byte of a GCM / ChaCha20 envelope, a
      changed `--aad`, another `--hkdf-ctx` in mode 2 -> exit 3; a
      ciphertext made locally (python `cryptography`, AES-256-GCM under the
      locally derived mode-2 key, 12-byte nonce) decrypts from raw parts.
