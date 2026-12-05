---
id: REQ-TOOL-050
title: hem-tool otp derive - provision a HOTP / TOTP seed a peer can reproduce
status: draft
priority: should
revision: 1   # 2026-12-05: drafted for hem-tool 2.0.0 (SDK 2.0.0-rc1), OTP + SYSTEM group; critique pass the same day: REQ-TOOL-031 added to depends_on
source: user decision 2026-12-05 (scope "Everything bound" - new commands for HOTP/TOTP, which need a seed); encedo-hem-c-api 2.0.0-rc1 include/ehem/keymgmt.h ehem_key_derive_params / ehem_key_derive (SDK REQ-KEY-009, REQ-KEY-012: target "SHA1" = the 20-byte OTP seed; OKM = HKDF-SHA512(salt, IKM, "encedo-derive:v1:" || type in lowercase), "REPRODUCIBLE off the device"; KID = the first 16 bytes of SHA-1 of the secret) and ehem_key_import_params ("there is no private or symmetric key import"); include/ehem/crypto.h ehem_otp_generate ("ehem_key_create() with type SHA1, or ehem_key_derive() with target SHA1"); SDK tests/integration/test_otp_live.c (the seed derived from a device CURVE25519 key and a local X25519 key)
depends_on: ["REQ-TOOL-031", "REQ-TOOL-032", "REQ-TOOL-033", "REQ-TOOL-037", "REQ-TOOL-040"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#3-the-cli"]
---

# hem-tool otp derive - provision a HOTP / TOTP seed a peer can reproduce

`hem-tool otp derive KID --label LABEL [--peer-pub FILE | --peer-kid
KID2] [--salt BYTES] [--descr STR]` SHALL create a `SHA1` key (a HOTP /
TOTP seed) inside the device by the device's documented key derivation
from the parent key KID - an ECDH agreement with the given peer, or,
without a peer, the secret of an HMAC SHA2 parent - and print the new
key's KID on stdout.

- **Why derive:** the device has no symmetric-key import, so the only
  seed another party can also hold is a derived one; `keys gen SHA1`
  makes a random seed no one outside the device knows (usable only with
  codes the device itself made). The derivation is public, so the peer
  computes the same 20-byte seed:
  `seed = HKDF-SHA512(salt, IKM, info = "encedo-derive:v1:sha1", L = 20)`,
  IKM = the ECDH shared secret (the x-coordinate for the NIST curves, the
  RFC 7748 output for X25519 / X448) or the HMAC parent's secret; the
  KID printed is the first 16 bytes of SHA-1(seed) in hex, so the peer
  can check it derived the same seed. The per-command help states this
  formula and that an authenticator app takes the seed as the base32
  secret of an `otpauth://` URI.
- **The peer:**
  - `--peer-pub FILE` - the peer's raw public key bytes, 1..67 (SECP*:
    the compressed SEC1 point, 33 / 49 / 67 bytes; X25519 32; X448 56 -
    the form `keys pub --raw` prints); KID is a device private key of
    the same curve with the ECDH flag (an Ed25519 key with ECDH serves
    as X25519);
  - `--peer-kid KID2` - a stored key of that curve with ECDH (e.g. an
    imported peer key);
  - neither - KID is an HMAC `SHA2-256` / `SHA2-384` / `SHA2-512` key
    (one parent, many seeds: one per salt).
  Both options together, an empty or unreadable FILE, or one above 67
  bytes is exit 2 with nothing sent.
- **`--salt BYTES`** (the REQ-TOOL-040 rule, 1..128 bytes): diversifies
  the seed - the same parent and peer give one seed per salt (one per
  account). `--label` (required, 1..64 printable ASCII) and `--descr`
  (at most 128 bytes, not starting with `EXTAID`) as `keys gen`.
- **What is sent:** type `SHA1`, no mode, no `return_pubkey`; the parent
  needs no `keymgmt:use` scope. hem-tool never sees the seed.
- **Auth:** any bearer; one scope, `keymgmt:gen` (one login or one push,
  REQ-TOOL-033). HTTPS only (exit 2 on `http://`, REQ-TOOL-037).
- **Outcomes:** 0 KID on stdout; 1 the device's 400 (REQ-TOOL-037) or
  406 with the line `the parent cannot derive: not a private ECDH key of
  the peer's curve (an HPKE-only or imported key cannot), a peer key of
  the wrong size or not on the curve, or - without a peer - not an HMAC
  SHA2-256/384/512 key`; 16 (409, REQ-TOOL-032) with the line `the seed
  already exists (the same parent, peer and salt give the same key -
  see keys list) or the key storage is full`; 2 / 13 / 14 / 15 as for
  every command.
- `conformance/exit-codes.json` gains `"otp derive": {}`.

**Rationale:** OTP codes are useful only if a second party holds the
seed. Firmware 1.3.x keeps symmetric material inside and offers exactly
one way to share it: the reproducible derivation (a peer that exchanged
public keys with the device converges on the same seed without the seed
ever crossing the wire). A dedicated `otp derive` names the purpose,
fixes the target type to `SHA1` and carries the off-device recipe in its
help; a general `keys derive` (any target type) would be a separate
command for the keys family if wanted. The peer public key comes from a
file because it is binary and long; the salt uses the shared BYTES rule.

**Acceptance criteria:**
- [ ] Unit (fake transport; the body shapes of the SDK's
      tests/unit/test_keymgmt.c `test_derive_pubkey_full_body` and
      `test_derive_salt_body`): `otp derive KID --label L --peer-pub
      <32-byte file> --salt hex:000102` sends exactly
      `{"kid":"<KID>","label":"L","type":"SHA1","pubkey":"<base64 of the 32 bytes>","hkdf_salt":"AAEC"}`
      to `POST /api/keymgmt/derive`;
      the reply `{"kid":"<32 hex>"}` gives stdout exactly that KID and a
      newline, exit 0.
- [ ] Unit (`test_derive_ext_kid_body`): `--peer-kid KID2` sends
      `"ext_kid":"<KID2>"` in place of `pubkey`; (`test_derive_hmac_parent_body`)
      no peer sends neither member.
- [ ] Unit: no `mode` and no `return_pubkey` member in any body; one
      acquisition with scope `keymgmt:gen` (the token request's scope
      claim, or one `ext/request` under `--mobile`).
- [ ] Unit: `--peer-pub` and `--peer-kid` together, a missing `--label`,
      a 65-character label, an empty or 68-byte peer file, `--salt
      hex:` of 129 bytes, `--descr EXTAIDx` and a 31-character KID each
      exit 2 with no request after the firmware check.
- [ ] Unit (`test_derive_406_device`, `test_derive_409_duplicate`): a 406
      exits 1 with the "cannot derive" line; a 409 exits 16 with the
      "already exists" line; a 400 exits 1 (REQ-TOOL-037).
- [ ] Registry: the help states the HKDF formula, the info string
      `encedo-derive:v1:sha1`, the KID check and the `keys gen SHA1`
      contrast (7-bit ASCII, REQ-TOOL-029).
- [ ] `conformance/exit-codes.json` lists `otp derive`; the C copy passes
      `conformance_sync`.
- [ ] Live (virtual HEM, integration; backend-free - the device plays
      both parties): two `keys gen CURVE25519` EHEMTEST keys A and B and
      their `keys pub --raw` files; `otp derive A --peer-pub B.pub --salt
      hex:<random 16 bytes>` exits 0 with a KID; `otp derive B --peer-pub
      A.pub` with the same salt exits 16 (the same seed, hence the same
      KID, already stored - the peer reproduces the seed); with another
      salt it exits 0 with a different KID; the REQ-TOOL-048 / 049 live
      cases run on the first seed; the EHEMTEST keys are removed
      afterwards.
- [ ] Attended or scripted (optional, outside the C suite): a local X25519
      peer and `openssl pkeyutl -derive` / `openssl kdf HKDF` reproduce
      the seed; its SHA-1 prefix equals the printed KID and `oathtool`
      gives the `otp code` values; recorded here.
