---
id: REQ-TOOL-041
title: hem-tool hpke seal - HPKE-seal a message to a device key or an external public key
status: draft
priority: should
revision: 1   # 2026-12-05: drafted for hem-tool 2.0.0 (crypto commands group); critique pass the same day: --pubkey renamed --peer-pub (the global parser has one shape per flag name; keys list --pubkey is a boolean), the any-token acquisition named, REQ-TOOL-037 added to depends_on
source: user decision 2026-12-05 (hem-tool 2.0.0, scope "Everything bound": new commands for HPKE seal / open; one --mobile push per command; exit 16 = device busy / wrong state, a device 400 keeps exit 1); encedo-hem-c-api 2.0.0-rc1 include/ehem/crypto.h, HPKE section (ehem_hpke_params, ehem_hpke_seal - SDK REQ-OPS-015; the suite table, the device limits msg 1..2048 / info 1..128 / aad 1..256, the recipient rules and the HPKE-mode 403); SDK docs/FW-1.3.1-DIFFERENCES.md rows "hpke/seal / open" (verified on v1.3.1-sim)
depends_on: ["REQ-TOOL-009", "REQ-TOOL-018", "REQ-TOOL-019", "REQ-TOOL-020", "REQ-TOOL-040", "REQ-TOOL-043", "REQ-TOOL-031", "REQ-TOOL-032", "REQ-TOOL-033", "REQ-TOOL-037"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#3-the-cli"]
---

# hem-tool hpke seal - HPKE-seal a message to a device key or an external public key

hem-tool SHALL provide an `hpke seal` subcommand that seals one message
with HPKE (RFC 9180, Base mode, single shot, done by the device - SDK
REQ-OPS-015) to exactly one recipient and writes the sealed message out:

- **Synopsis:** `hpke seal (KID [--x25519-kid KID2] | --peer-pub FILE --kem
  KEM) [--kdf KDF] [--aead AEAD] [--info BYTES] [--aad BYTES] [--in FILE]
  [--out FILE | --enc-out FILE --ct-out FILE]`.
- **Recipient:** `KID` - a key in the device (32 hex chars); a key pair
  must have been created with mode `HPKE` (REQ-TOOL-009), a public-only
  key needs none. `--x25519-kid KID2` makes the pair X-Wing: `KID` the
  MLKEM768 key, `KID2` the CURVE25519 key. Or `--peer-pub FILE` - an
  external recipient's serialized HPKE public key, raw bytes (1..1568, e.g.
  from `keys pub --raw` or `xwing pub --raw`), with `--kem KEM` naming its
  KEM (`DHKEM-P256`, `DHKEM-P384`, `DHKEM-P521`, `DHKEM-X25519`,
  `DHKEM-X448`, `MLKEM512`, `MLKEM768`, `MLKEM1024`, `X-Wing`).
- **Suite:** `--kdf` (`HKDF-SHA256` / `-SHA384` / `-SHA512`) and `--aead`
  (`AES128-GCM`, `AES256-GCM`, `CHACHA20-POLY1305`) are passed verbatim;
  omitted, the device uses the KEM's default.
- **Inputs:** the message from `--in FILE` or stdin, binary-safe, 1..2048
  bytes (never from the command line); `--info` (0..128 bytes) and `--aad`
  (0..256 bytes) per REQ-TOOL-040.
- **Output:** by default the REQ-TOOL-043 envelope on stdout, or in
  `--out FILE`; with `--enc-out FILE --ct-out FILE` (always both) the raw
  encapsulated key and the raw ciphertext (AEAD ciphertext || 16-byte tag)
  in those files for another RFC 9180 implementation, stdout empty, the
  suite on stderr. Neither output is secret.
- **Auth:** any bearer (REQ-TOOL-019); exactly one login or one `--mobile`
  confirmation per run - for `KID`, for the X-Wing pair, and for
  `--peer-pub` (which needs any valid token: one `keymgmt:search`
  acquisition when the run holds none, so the push text on the phone is
  predictable).
- **Exit codes:** 0 sealed; 2 usage - neither or both recipients, `--kem`
  with `KID`, `--peer-pub` without `--kem`, `--x25519-kid` without `KID`,
  `--out` with `--enc-out` / `--ct-out`, only one of `--enc-out` /
  `--ct-out`, an empty or over-2048-byte message, an unreadable input,
  a REQ-TOOL-040 refusal, an `http://` device URL - all before any
  request; 1 runtime - a device refusal (a 400 included), a key not found
  (naming the KID), and the device's 403 with a message that names the
  likely cause (the key pair lacks mode `HPKE`, or its type is no HPKE
  KEM); 13 / 14 the `--mobile` outcomes; 15 / 16 the common firmware /
  device-state codes.

**Rationale:** user decision 2026-12-05 binds every SDK 2.0 capability
into the tool. HPKE is the device's standard public-key encryption: a
message sealed here opens in any RFC 9180 implementation, and a message
sealed to an HPKE-mode key opens only inside the HEM (REQ-TOOL-042). The
`--peer-pub` form lets an operator use the device's DRBG and key schedule to
seal to anyone's key. Plaintext is read from a file or stdin only, so it
never reaches the shell history. The two output forms serve the two
receivers: hem-tool itself (one self-describing envelope) and foreign
libraries (raw enc and ct, the RFC 9180 wire values).

**Acceptance criteria:**
- [ ] Unit (fake transport, firmware 1.3.x replies shaped as the SDK's
      tests/unit/test_hpke.c `seal_reply`): `KID` sends exactly
      `{kid, msg}`; `KID --x25519-kid KID2` `{kid, ext_kid, msg}`;
      `--peer-pub F --kem DHKEM-X25519` `{pubkey, kem, msg}`; `--kdf`,
      `--aead`, `--info`, `--aad` add their members; the message read
      from `--in` and from stdin is the same bytes (a NUL byte included).
- [ ] Unit: for a scripted reply (suite `0020-0001-0003`, enc 32 B, ct
      msg + 16 B) stdout is byte-identical to the
      `conformance/hpke-envelope.json` write vector; `--enc-out` /
      `--ct-out` files hold exactly the raw enc and ct and stdout is
      empty.
- [ ] Unit: every usage case listed above exits 2 with zero transport
      calls; the boundaries msg 2048, info 128, aad 256 are sent.
- [ ] Unit: device 400 -> exit 1 (not 2); 403 -> exit 1 with a message
      containing `HPKE`; 404 -> exit 1 naming the KID; 409 -> exit 16.
- [ ] Unit (`--mobile`, acquisition counter): `KID`, the X-Wing pair and
      `--peer-pub` each cost exactly one confirmation.
- [ ] Live (virtual HEM, `EHEMTEST` keys): a message sealed to a CURVE25519
      key created with mode `HPKE` opens with `hpke open` to the same
      bytes; `--peer-pub` = `keys pub --raw` of an HPKE SECP256R1 key (33 B
      compressed) with `--kem DHKEM-P256` opens on the device with that
      KID; a CURVE25519 key without mode `HPKE` -> exit 1 with the `HPKE`
      hint.
