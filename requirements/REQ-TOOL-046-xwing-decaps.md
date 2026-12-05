---
id: REQ-TOOL-046
title: hem-tool xwing decaps - X-Wing decapsulation with a device key pair
status: draft
priority: should
revision: 1   # 2026-12-05: drafted for hem-tool 2.0.0 (crypto commands group); critique pass the same day: the key named as hem-tool creates it, the secret-output rule referenced (REQ-TOOL-038), REQ-TOOL-037 / 038 added to depends_on
source: user decision 2026-12-05 (hem-tool 2.0.0, scope "Everything bound": new X-Wing commands; one --mobile push per command; exit 16 = device busy / wrong state, a device 400 keeps exit 1); encedo-hem-c-api 2.0.0-rc1 include/ehem/crypto.h, ehem_xwing_decaps (SDK REQ-OPS-014: kid = an ATTESTED MLKEM768 private key without the HPKE flag, ext_kid = a CURVE25519 private key with the ECDH flag; ct exactly EHEM_XWING_CT_LEN 1120 B; IMPLICIT REJECTION of an altered ct_M; a low-order ct_X = 406; ehem_mlkem_secret_free zeroizes)
depends_on: ["REQ-TOOL-018", "REQ-TOOL-019", "REQ-TOOL-020", "REQ-TOOL-045", "REQ-TOOL-031", "REQ-TOOL-032", "REQ-TOOL-033", "REQ-TOOL-037", "REQ-TOOL-038"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#3-the-cli"]
---

# hem-tool xwing decaps - X-Wing decapsulation with a device key pair

hem-tool SHALL provide an `xwing decaps KID --x25519-kid KID2` subcommand
that reads an X-Wing ciphertext and has the device decapsulate it with
the MLKEM768 key `KID` - a key pair generated in the device (not
imported), without mode `HPKE` - and the private CURVE25519 key `KID2`
with ECDH (SDK REQ-OPS-014), outputting the 32-byte shared secret:

- **Synopsis:** `xwing decaps KID --x25519-kid KID2 [--in FILE]
  [--out FILE | --hex | --raw]`.
- **Input:** the ciphertext from `--in FILE` or stdin, never from the
  command line: exactly 1120 raw bytes, or the standard padded base64 of
  1120 bytes (surrounding whitespace ignored) - the two forms
  `xwing encaps` writes with `--ct-out` or prints on its `ct:` line.
  Anything else is a usage error before any request.
- **Output:** the shared secret as padded base64 plus a newline (`--hex`:
  lowercase hex; `--raw`: the 32 bytes alone); `--out FILE` writes the
  raw bytes. The secret is a secret output (REQ-TOOL-038): `--out` is
  new-file-only. The per-command help states that success proves
  nothing about the ciphertext: an altered ML-KEM part still yields a
  (wrong) secret, so what is derived from it must be authenticated
  downstream.
- **Auth:** any bearer (REQ-TOOL-019); one login or one `--mobile`
  confirmation per run for the two keys together.
- **Exit codes:** 0 decapsulated; 2 usage (a missing or malformed KID or
  KID2, KID equal to KID2, an unreadable input, a ciphertext that is
  neither 1120 raw bytes nor their base64, more than one of `--out` /
  `--hex` / `--raw`, an existing `--out` path, an `http://` device URL -
  before any request); 1 runtime (a device refusal, a 400 included: a
  public-only key, a key with mode `HPKE`, a wrong type; either key not
  found; the device's 406 for a failed X25519 step); 13 / 14 the
  `--mobile` outcomes; 15 / 16 the common firmware / device-state codes.

**Rationale:** the receiver's half of X-Wing (REQ-TOOL-045): with
decapsulation the device-held pair is usable as an X-Wing KEM key by
anyone who has its public key (REQ-TOOL-044). Accepting both the raw and
the base64 form lets the encaps output be fed back without conversion;
the fixed 1120-byte size makes the two forms unambiguous. The implicit
rejection warning is part of the contract the SDK documents and the
operator must know.

**Acceptance criteria:**
- [ ] Unit (fake transport, firmware 1.3.x reply `{alg:"X-Wing", ss}`
      shaped as the SDK's tests/unit/test_xwing.c): a 1120-byte raw
      ciphertext from `--in` and the base64 of it on stdin (with a
      trailing newline) send the same `{kid, ext_kid, ct}` body; stdout
      is the base64 of the 32 scripted bytes plus a newline; `--hex` /
      `--raw` / `--out` switch the output (`--raw`: exactly 32 bytes;
      `--out`: stdout empty; the REQ-TOOL-038 criteria hold).
- [ ] Unit: a ciphertext of 1119 or 1121 raw bytes, base64 of 1119
      bytes, an empty input, `--hex --raw`, KID equal to KID2 -> exit 2
      with zero transport calls.
- [ ] Unit: one token acquisition whose scope claim is the two-value set
      (with `--mobile`: one confirmation); device 400 -> exit 1 (not 2),
      404 -> exit 1, 406 -> exit 1, 409 -> exit 16.
- [ ] Unit: `help xwing decaps` contains the implicit-rejection warning.
- [ ] Live (virtual HEM, an `EHEMTEST` MLKEM768 + CURVE25519 pair): the
      ciphertext of `xwing encaps --ct-out` decapsulates to the encaps
      `ss`; with one byte of the first 1088 changed it still exits 0 with
      a different secret; with the last 32 bytes all zero -> exit 1.
