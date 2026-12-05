---
id: REQ-TOOL-045
title: hem-tool xwing encaps - X-Wing encapsulation to a device key pair
status: draft
priority: should
revision: 1   # 2026-12-05: drafted for hem-tool 2.0.0 (crypto commands group); critique pass the same day: the secret-output rule referenced (REQ-TOOL-038), REQ-TOOL-037 / 038 added to depends_on
source: user decision 2026-12-05 (hem-tool 2.0.0, scope "Everything bound": new X-Wing commands; one --mobile push per command; exit 16 = device busy / wrong state, a device 400 keeps exit 1); encedo-hem-c-api 2.0.0-rc1 include/ehem/crypto.h, ehem_xwing_encaps (SDK REQ-OPS-014: kid = an MLKEM768 key with a public part, ext_kid = a CURVE25519 key with the ECDH flag, either may be public-only; one bearer for both per-key scopes; ss 32 B, ct EHEM_XWING_CT_LEN 1120 B; ehem_mlkem_encaps_result_free zeroizes ss)
depends_on: ["REQ-TOOL-018", "REQ-TOOL-019", "REQ-TOOL-020", "REQ-TOOL-044", "REQ-TOOL-031", "REQ-TOOL-032", "REQ-TOOL-033", "REQ-TOOL-037", "REQ-TOOL-038"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#3-the-cli"]
---

# hem-tool xwing encaps - X-Wing encapsulation to a device key pair

hem-tool SHALL provide an `xwing encaps KID --x25519-kid KID2` subcommand
that has the device run the X-Wing hybrid KEM encapsulation (ML-KEM-768 +
X25519, draft-connolly-cfrg-xwing-kem; SDK REQ-OPS-014) to the pair of
the MLKEM768 key `KID` and the CURVE25519 key `KID2`, and outputs the
1120-byte ciphertext and the 32-byte shared secret:

- **Synopsis:** `xwing encaps KID --x25519-kid KID2 [--ct-out FILE]
  [--ss-out FILE] [--hex]`.
- **Keys:** `KID` an MLKEM768 key with a public part (a key pair, a key
  with mode `HPKE`, or a public-only key); `KID2` a CURVE25519 key with
  ECDH (not an HPKE-only key). Either may be public-only, so a pair
  imported from someone else is encapsulated to as well.
- **Output:** on stdout the line `ct: <value>` then the line
  `ss: <value>`, the values padded base64 (`--hex`: lowercase hex); a
  value written to a file (raw bytes) is left out of stdout - with both
  files stdout is empty. The shared secret is a secret output
  (REQ-TOOL-038): `--ss-out` is new-file-only, and the `ss:` line is the
  secret on stdout; `--ct-out` (not secret) overwrites.
- **Auth:** any bearer (REQ-TOOL-019); one login or one `--mobile`
  confirmation per run for the two keys together.
- **Exit codes:** 0 encapsulated; 2 usage (a missing or malformed KID or
  KID2, KID equal to KID2 in any case, an existing `--ss-out` path, an
  unwritable `--ct-out`, an `http://` device URL - before any request);
  1 runtime (a device refusal, a 400 included: a key of the wrong type or
  without ECDH; either key not found; the KEM step failed); 13 / 14 the
  `--mobile` outcomes; 15 / 16 the common firmware / device-state codes.

**Rationale:** user decision 2026-12-05 binds every SDK 2.0 capability
into the tool, and X-Wing is the post-quantum hybrid KEM new in firmware
1.3.1. Encapsulation gives the sender's half - a fresh shared secret and
the ciphertext the holder of the private pair decapsulates
(REQ-TOOL-046) - so the command is both the interop probe against other
X-Wing implementations and the living documentation of the binding.
Labeled lines keep the two outputs of one run together and greppable
(the `logs key` precedent); the file outputs keep the secret out of
terminals and logs when wanted.

**Acceptance criteria:**
- [ ] Unit (fake transport, firmware 1.3.x reply `{alg:"X-Wing", ss, ct}`
      shaped as the SDK's tests/unit/test_xwing.c): the body is exactly
      `{kid, ext_kid}` with the KIDs as typed; stdout is exactly
      `ct: <base64 of the 1120 scripted bytes>\nss: <base64 of the 32>\n`;
      `--hex` gives the same lines in hex; `--ct-out` / `--ss-out` files
      hold the raw bytes and the matching line is absent.
- [ ] Unit: the REQ-TOOL-038 criteria hold for `--ss-out` and for the
      `ss:` line on a terminal; KID equal to KID2 (other case), a
      malformed KID2 -> exit 2 with zero transport calls.
- [ ] Unit: one token acquisition whose scope claim is the two-value set
      (with `--mobile`: one confirmation); device 400 -> exit 1 (not 2),
      404 -> exit 1, 406 -> exit 1, 409 -> exit 16.
- [ ] Live (virtual HEM, an `EHEMTEST` MLKEM768 + CURVE25519 pair):
      `xwing encaps` prints a 1120-byte ct and a 32-byte ss, and
      `xwing decaps` of that ct prints the same ss (REQ-TOOL-046); an
      ED25519 `--x25519-kid` -> exit 1.
