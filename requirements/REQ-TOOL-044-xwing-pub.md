---
id: REQ-TOOL-044
title: hem-tool xwing pub - print the X-Wing public key of a device key pair
status: draft
priority: should
revision: 1   # 2026-12-05: drafted for hem-tool 2.0.0 (crypto commands group); critique pass the same day: hpke seal --peer-pub in the rationale, REQ-TOOL-037 added to depends_on
source: user decision 2026-12-05 (hem-tool 2.0.0, scope "Everything bound": new X-Wing commands; one --mobile push per command via scope sets); encedo-hem-c-api 2.0.0-rc1 include/ehem/crypto.h, X-Wing sizes ("the X-Wing public key is pk_M (the MLKEM768 key's 1184 B) || pk_X (the CURVE25519 key's 32 B, little-endian) - the caller assembles it from the two ehem_key_get() pubkeys when it publishes the pair (the SDK has no helper for it)", EHEM_XWING_PUBKEY_LEN 1216), HPKE suite table (X-Wing Npk 1216 B = pk_M || pk_X); include/ehem/auth.h ehem_auth_prefetch (SDK REQ-AUTH-014)
depends_on: ["REQ-TOOL-007", "REQ-TOOL-018", "REQ-TOOL-019", "REQ-TOOL-020", "REQ-TOOL-031", "REQ-TOOL-032", "REQ-TOOL-033", "REQ-TOOL-037"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#3-the-cli"]
---

# hem-tool xwing pub - print the X-Wing public key of a device key pair

hem-tool SHALL provide an `xwing pub KID --x25519-kid KID2` subcommand
that reads the public keys of the MLKEM768 key `KID` and the CURVE25519
key `KID2` and prints the 1216-byte X-Wing public key `pk_M || pk_X` (the
1184-byte ML-KEM-768 encapsulation key followed by the 32-byte X25519
public key) - padded base64 by default, `--hex` for lowercase hex, `--raw`
for the 1216 bytes alone:

- Both keys are read under one bearer for the two per-key scopes: one
  login, or one `--mobile` confirmation, per run.
- `KID` must be an MLKEM768 key with a 1184-byte public key and `KID2` a
  CURVE25519 key with a 32-byte one (key pairs or public-only keys);
  anything else is exit 1 naming the key and its type, with nothing on
  stdout.
- One note on stderr says what the pair serves, from the two keys' modes:
  `xwing encaps/decaps` (KID without mode `HPKE`, KID2 with ECDH) and/or
  `hpke seal/open --x25519-kid` (both with mode `HPKE`).
- Exit codes: 0 printed; 2 usage (a missing or malformed KID or KID2, KID
  equal to KID2, `--hex` with `--raw`, an `http://` device URL - before
  any request); 1 runtime (a key not found, a wrong type, a device
  refusal); 13 / 14 the `--mobile` outcomes; 15 / 16 the common
  firmware / device-state codes.

**Rationale:** X-Wing has no key type in the device - an X-Wing key is a
pair of device keys - and the SDK leaves publishing the combined public
key to the caller. Without this command a sender outside the HEM (another
X-Wing or RFC 9180 implementation, or `hpke seal --peer-pub ... --kem
X-Wing`) could not obtain the value to encapsulate or seal to, so X-Wing
would not be usable end to end. Two `keys pub --raw` outputs concatenated
give the same bytes, but at the price of two confirmations in `--mobile`
mode and of knowing the order and the sizes.

**Acceptance criteria:**
- [ ] Unit (fake transport, firmware 1.3.x `keymgmt/get` records with
      flag-set types, shaped as the SDK's tests/unit/test_xwing.c and
      test_keymgmt get fixtures): an MLKEM768 record with a 1184-byte
      pubkey and a CURVE25519 record with a 32-byte pubkey -> stdout is
      base64 of exactly their concatenation, MLKEM first; `--hex` and
      `--raw` switch the encoding (`--raw`: exactly 1216 bytes, nothing
      else on stdout).
- [ ] Unit: one token acquisition whose scope claim is the two-value set
      `keymgmt:use:<KID> keymgmt:use:<KID2>` for both gets (acquisition
      counter = 1; with `--mobile`, one confirmation).
- [ ] Unit: KID an MLKEM512 or ED25519 key, KID2 an ED25519 key or a key
      without a public part -> exit 1 naming the type, stdout empty; KID
      equal to KID2, a missing KID2, `--hex --raw` -> exit 2 with zero
      transport calls; a 404 -> exit 1 naming the KID.
- [ ] Live (virtual HEM, an `EHEMTEST` MLKEM768 + CURVE25519 pair):
      `xwing pub --raw` is 1216 bytes, equal to `keys pub KID --raw`
      followed by `keys pub KID2 --raw`.
