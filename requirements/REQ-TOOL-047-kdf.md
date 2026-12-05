---
id: REQ-TOOL-047
title: hem-tool kdf - derive key material from a device HMAC key (HKDF or SP 800-108)
status: draft
priority: should
revision: 1   # 2026-12-05: drafted for hem-tool 2.0.0 (crypto commands group); critique pass the same day: the secret-output rule referenced (REQ-TOOL-038), REQ-TOOL-037 / 038 added to depends_on, BYTES values prefixed (REQ-TOOL-040 rev 2)
source: user decision 2026-12-05 (hem-tool 2.0.0, scope "Everything bound": new KDF command; one --mobile push per command; exit 16 = device busy / wrong state, a device 400 keeps exit 1); encedo-hem-c-api 2.0.0-rc1 include/ehem/crypto.h, ehem_kdf (SDK REQ-OPS-011: kid = an HMAC SHA2-256 / -384 / -512 key, its hash is the HKDF / PRF hash; alg "HKDF" or "SP800-108"; okm 16..128 bytes; salt (HKDF only) and info 0..128 bytes; an info starting "encedo-" refused; the bytes leave the device and are secret)
depends_on: ["REQ-TOOL-009", "REQ-TOOL-018", "REQ-TOOL-019", "REQ-TOOL-020", "REQ-TOOL-040", "REQ-TOOL-031", "REQ-TOOL-032", "REQ-TOOL-033", "REQ-TOOL-037", "REQ-TOOL-038"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#3-the-cli"]
---

# hem-tool kdf - derive key material from a device HMAC key

hem-tool SHALL provide a `kdf KID` subcommand that has the device derive
key material from the stored HMAC SHA2 key `KID` (SDK REQ-OPS-011) and
outputs the derived bytes:

- **Synopsis:** `kdf KID [--alg HKDF|SP800-108] [--len N] [--salt BYTES]
  [--info BYTES] [--out FILE | --hex | --raw]`.
- **Derivation:** `--alg HKDF` (the default; RFC 5869 with the key as
  IKM) or `--alg SP800-108` (NIST SP 800-108r1 counter mode, HMAC PRF; no
  salt); the hash is the key's (SHA2-256 / -384 / -512). `--len N` is the
  output length, 16..128 bytes (default 32). `--salt` (HKDF only) and
  `--info` take 0..128 bytes per REQ-TOOL-040; an info starting with
  `encedo-` is reserved for the device's own labels and refused.
- **Output:** the derived bytes as padded base64 plus a newline (`--hex`:
  lowercase hex; `--raw`: the bytes alone); `--out FILE` writes the raw
  bytes. The bytes are secret key material, a secret output
  (REQ-TOOL-038): `--out` is new-file-only, and the per-command help
  recommends it.
- **Auth:** any bearer (REQ-TOOL-019); one login or one `--mobile`
  confirmation per run.
- **Exit codes:** 0 derived; 2 usage (a missing or malformed KID, an
  `--alg` other than the two literals, N outside 16..128 or not a
  number, `--salt` with `SP800-108`, a REQ-TOOL-040 refusal, an info
  starting `encedo-`, more than one of `--out` / `--hex` / `--raw`, an
  existing `--out` path, an `http://` device URL - before any request);
  1 runtime (a device refusal, a 400 included - the message then says
  that `kdf` needs an HMAC SHA2-256 / -384 / -512 key; a key not found,
  naming the KID; the device's 406); 13 / 14 the `--mobile` outcomes;
  15 / 16 the common firmware / device-state codes.

**Rationale:** user decision 2026-12-05 binds every SDK 2.0 capability
into the tool. The KDF endpoint (new in firmware 1.3.1) turns one stored
HMAC key into any number of application keys - per tenant, per file, per
session - without the root key ever leaving the HEM; HKDF and SP 800-108
are the two derivations interoperable libraries and PKCS#11
(CKM_SP800_108_COUNTER_KDF) speak. The salt and info are context, not
secrets, so the REQ-TOOL-040 values fit; the output is the secret, so it
gets the file discipline of the other secret outputs.

**Acceptance criteria:**
- [ ] Unit (fake transport, firmware 1.3.x reply `{okm}` shaped as the
      SDK's tests/unit/test_kdf.c `okm_reply`): `kdf KID --salt hex:0102
      --info text:app` sends exactly `{kid, alg:"HKDF", len:32, salt,
      info}`; `--alg SP800-108 --len 64 --info hex:00` sends `{kid,
      alg:"SP800-108", len:64, info}`; no salt / info member when absent;
      stdout is base64 of the scripted bytes plus a newline; `--hex`,
      `--raw` (exactly N bytes) and `--out` (stdout empty; the
      REQ-TOOL-038 criteria hold) switch the output.
- [ ] Unit: `--len 15`, `--len 129`, `--len x`, `--alg hkdf`, `--salt
      text:s --alg SP800-108`, `--info text:encedo-x`, `--info app`
      (unprefixed, REQ-TOOL-040), `--hex --raw` -> exit 2 with zero
      transport calls;
      `--len 16`, `--len 128` and `--info text:encedo` are sent.
- [ ] Unit: device 400 -> exit 1 (not 2) with a message naming HMAC
      SHA2; 404 -> exit 1 naming the KID; 406 -> exit 1; 409 -> exit 16;
      one token acquisition (with `--mobile`: one confirmation).
- [ ] Live (virtual HEM): on an `EHEMTEST` SHA2-256 key, two runs with the
      same inputs print the same bytes, another `--info` gives other
      bytes, `--len 128` gives 128 bytes; an `EHEMTEST` SHA3-256 key ->
      exit 1.
