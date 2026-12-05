---
id: REQ-TOOL-042
title: hem-tool hpke open - open an HPKE-sealed message with a device key
status: draft
priority: should
revision: 1   # 2026-12-05: drafted for hem-tool 2.0.0 (crypto commands group); critique pass the same day: the secret-output rule referenced (REQ-TOOL-038), REQ-TOOL-037 / 038 added to depends_on
source: user decision 2026-12-05 (hem-tool 2.0.0, scope "Everything bound": new commands for HPKE seal / open; one --mobile push per command; exit 16 = device busy / wrong state, a device 400 keeps exit 1); encedo-hem-c-api 2.0.0-rc1 include/ehem/crypto.h, HPKE section (ehem_hpke_open - SDK REQ-OPS-016: private keys with the HPKE mode only, kdf / aead / info / aad equal to the sealing side, 406 = the open failed: authentication or an invalid enc; ehem_hpke_opened_free zeroizes the plaintext)
depends_on: ["REQ-TOOL-009", "REQ-TOOL-018", "REQ-TOOL-019", "REQ-TOOL-020", "REQ-TOOL-040", "REQ-TOOL-041", "REQ-TOOL-043", "REQ-TOOL-031", "REQ-TOOL-032", "REQ-TOOL-033", "REQ-TOOL-037", "REQ-TOOL-038"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#3-the-cli"]
---

# hem-tool hpke open - open an HPKE-sealed message with a device key

hem-tool SHALL provide an `hpke open` subcommand that opens one HPKE
Base-mode, single-shot sealed message with a device key (SDK
REQ-OPS-016) and writes the plaintext, exiting with the dedicated code 3
when the message does not open:

- **Synopsis:** `hpke open KID [--x25519-kid KID2] [--in FILE | --enc FILE
  --ct FILE [--kdf KDF] [--aead AEAD]] [--info BYTES] [--aad BYTES]
  [--out FILE]`.
- **Key:** `KID` - a private key created with mode `HPKE`
  (REQ-TOOL-009); with `--x25519-kid KID2` the X-Wing pair (`KID` the
  MLKEM768 key, `KID2` the CURVE25519 key, both with mode `HPKE`).
- **Sealed message:** the REQ-TOOL-043 envelope from `--in FILE` or stdin
  (its `kdf` and `aead` are used; `--kdf` / `--aead` beside it are a usage
  error), or the raw values of a foreign sealer - `--enc FILE` and
  `--ct FILE`, always both - with `--kdf` / `--aead` (omitted = the KEM's
  default). `--info` and `--aad` (REQ-TOOL-040; 0..128 / 0..256 bytes)
  must equal the sealing side's; the envelope never carries them.
- **Output:** the plaintext bytes exactly, on stdout (binary-safe, nothing
  else on stdout) or in `--out FILE`. The plaintext is a secret output
  (REQ-TOOL-038): `--out` is new-file-only.
- **Auth:** any bearer (REQ-TOOL-019); exactly one login or one `--mobile`
  confirmation per run, for `KID` or for the X-Wing pair.
- **Exit codes:** 0 opened; 3 the message did not open - the device's
  authentication failure (ciphertext, enc, info, aad, kdf / aead or key
  differ from the sealing side; for ML-KEM / X-Wing also a changed enc),
  with that list in the message; 2 usage - no `KID`, a malformed
  envelope (REQ-TOOL-043), only one of `--enc` / `--ct`, `--enc` with
  `--in`, `--kdf` / `--aead` beside an envelope, an enc of 0 or over 1568
  bytes, a ciphertext outside 17..2064 bytes, a REQ-TOOL-040 refusal, an
  existing `--out` path, an `http://` device URL - all before any
  request; 1 runtime - a device refusal (a 400 included: wrong enc length
  for the key, a public-only or non-HPKE key type), a key not found, and
  the device's 403 with a message naming the missing mode `HPKE`; 13 / 14
  the `--mobile` outcomes; 15 / 16 the common firmware / device-state
  codes.

**Rationale:** user decision 2026-12-05 binds every SDK 2.0 capability
into the tool. A key with mode `HPKE` has neither ECDH nor ExDSA, so a
message sealed to it opens only here, inside the HEM - the device's
"decrypt for me, never give me the key" operation. A failed open is the
expected outcome of a tampered or misaddressed message, which scripts
must tell apart from a device or login error - hence exit 3, the first
free per-command code (as `selftest` uses 3 for its fault verdict). The
info / aad stay out of the envelope so the opener states the context it
expects instead of trusting the sender's copy.

**Acceptance criteria:**
- [ ] Unit (fake transport, firmware 1.3.x replies shaped as the SDK's
      tests/unit/test_hpke.c open replies `{mode, suite, kem, kdf, aead,
      plaintext}`): an envelope from `--in` and from stdin sends exactly
      `{kid, kdf, aead, enc, ct}` with the envelope's values (plus
      `ext_kid`, `info`, `aad` when given); `--enc` / `--ct` without
      `--kdf` / `--aead` sends `{kid, enc, ct}`; stdout carries exactly
      the scripted plaintext bytes (a NUL byte included) and nothing else.
- [ ] Unit: a device 406 -> exit 3 with a message naming the causes; 400
      -> exit 1; 403 -> exit 1 with a message containing `HPKE`; 404 ->
      exit 1 naming the KID; 409 -> exit 16.
- [ ] Unit: every usage case listed above exits 2 with zero transport
      calls; enc 1 / 1568 and ct 17 / 2064 bytes are sent.
- [ ] Unit: `--out` writes the plaintext to a new file and stdout stays
      empty; the REQ-TOOL-038 criteria hold for `hpke open --out`.
- [ ] Unit (`--mobile`, acquisition counter): `KID` and the X-Wing pair
      each cost exactly one confirmation.
- [ ] Live (virtual HEM, `EHEMTEST` keys created with mode `HPKE`): seal
      then open round-trips for a CURVE25519 key and for the MLKEM768 +
      CURVE25519 X-Wing pair; the same envelope with another `--aad`, or
      with one ct byte changed -> exit 3.
