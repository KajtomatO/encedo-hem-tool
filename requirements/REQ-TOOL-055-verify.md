---
id: REQ-TOOL-055
title: hem-tool verify - check a signature with a device key (the DER or raw form `sign` prints, EdDSA, ML-DSA)
status: draft
priority: should
revision: 1   # 2026-12-05 round-3 review: the Live criterion split into what the CI `live` suite proves (c/tests/integration, backend-free: device-to-device round trips) and an attended host-reference criterion (a local computation outside the C tests, still open unless evidence is named); 2026-12-05: drafted for hem-tool 2.0.0 (second set of user decisions, (a))
source: user decision 2026-12-05, second set (a) ("verify - device-side signature verification accepting the DER that 'sign' prints, plus --p1363"); encedo-hem-c-api 2.0.0-rc1 include/ehem/crypto.h ehem_verify (SDK REQ-OPS-003: the sign vocabulary and scope, the signature as raw r || s of exactly 2 x the curve size or raw EdDSA, 1..EHEM_VERIFY_SIG_MAX 148 bytes; EHEM_OK only on {"verified": true}, EHEM_ERR_VERIFY_FAILED on false; 400 / 403 / 404 / 409) and ehem_mldsa_verify (SDK REQ-OPS-008: the five modes, a key pair or an imported ML-DSA public key, EHEM_ERR_VERIFY_FAILED, the 7300-byte body limit refused locally); include/ehem/keymgmt.h ehem_key_get / ehem_key_type_parse (ehem_key_type_info.sig_len)
depends_on: ["REQ-TOOL-008", "REQ-TOOL-018", "REQ-TOOL-019", "REQ-TOOL-020", "REQ-TOOL-031", "REQ-TOOL-032", "REQ-TOOL-033", "REQ-TOOL-037", "REQ-TOOL-039", "REQ-TOOL-040"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#3-the-cli"]
---

# hem-tool verify - check a signature with a device key

hem-tool SHALL provide a `verify KID` subcommand that has the device check
one signature over one message with the key KID - ECDSA, EdDSA, or ML-DSA
for an ML-DSA key - accepting the signature in every form `sign` writes
(REQ-TOOL-008), and that reports the verdict by its exit code.

- **Synopsis:** `verify KID --sig BYTES [--alg ALG] [--in FILE] [--sigctx
  STR] [--p1363]`.
- **The message:** from `--in FILE` or stdin, binary-safe, 1..2048 bytes -
  the same bytes `sign` read (for the prehashed selectors `ECDSA`,
  `HashML-DSA-*`, `ML-DSA-mu` the digest / mu, as for `sign`).
- **The signature:** `--sig BYTES` by the REQ-TOOL-040 rule, which covers
  the three forms `sign` prints: `b64:<sign's default output>`,
  `hex:<sign --hex output>`, `file:<the file sign --raw wrote>`. Cap 4627
  bytes (ML-DSA-87).
- **ECDSA form:** by default the signature is DER (`SEQUENCE { r, s }`,
  what `sign` prints and what OpenSSL writes); hem-tool converts it to the
  raw `r || s` the device checks, each half left-padded to the key's curve
  size. `--p1363`: the signature is already the raw `r || s`. The DER is
  parsed strictly (one SEQUENCE of two positive INTEGERs, minimal lengths,
  nothing after it) before any request; an integer longer than the key's
  curve size is not this key's signature (exit 3, no verify request).
  `--p1363` with a non-ECDSA key or selector -> exit 2.
- **`--alg ALG`:** the `sign` vocabulary, verbatim; an ML-DSA mode
  selects the ML-DSA verification. Omitted -> the key's family default of
  REQ-TOOL-008 (SHA*WithECDSA by curve, `Ed25519`, `Ed448`, pure
  `ML-DSA`). The mode, context and (HashML-DSA) hash must be the signing
  ones. `--sigctx STR`: as `sign`.
- **The key:** a key pair or an imported public key (REQ-TOOL-066) with
  the ExDSA mode, or any ML-DSA key with a public part. hem-tool reads the
  key's type first (`keys pub`'s get) - for the default selector and the
  curve size of the DER conversion - on the same per-key bearer.
- **Output:** on a valid signature `signature: valid` on stdout, exit 0;
  on an invalid one `signature: NOT valid` on stderr, exit 3. Only the
  device's `{"verified": true}` is a valid signature (the SDK fails
  closed); a reply without that boolean is exit 1, never 0.
- **Auth:** any bearer (REQ-TOOL-019); one scope, `keymgmt:use:<KID>`,
  serves the get and the verify - one login or one push (REQ-TOOL-033).
  HTTPS only (an `http://` URL is exit 2, nothing sent).
- **Exit codes:** 0 valid; 3 not valid (the device's `false`, an ECDSA
  half longer than the curve, an EdDSA / ML-DSA signature of the wrong
  size - the device folds these into `false`); 2 usage (a missing or
  malformed KID or `--sig`, a REQ-TOOL-040 refusal, a malformed DER, an
  empty or over-2048-byte message, `--p1363` on a non-ECDSA key, an
  ML-DSA request over the device's 7300-byte body limit - the SDK's own
  refusal, nothing sent - an `http://` URL); 1 runtime (a device refusal,
  a 400 included - the message then names the likely cause: the selector
  does not fit the key, the key lacks the ExDSA mode or a public part, an
  ECDSA digest of a bad length; a key not found, naming the KID; a
  protocol error); 13 / 14 the `--mobile` outcomes; 15 / 16 the common
  firmware / device-state codes.

**Rationale:** user decision 2026-12-05 (second set) adds device-side
verification: the device checks signatures made elsewhere against an
imported public key (REQ-TOOL-066) - OpenSSL, a PKCS#11 peer, a phone -
and closes the loop on `sign` for operators without a local crypto
toolkit. Accepting exactly `sign`'s output forms keeps `sign | verify`
scripts trivial; the DER conversion is the inverse of the one `sign`
already does. A verdict in the exit code follows `hpke open` and `otp
verify` (exit 3 = the cryptographic "no"), so scripts can branch without
parsing text.

**Acceptance criteria:**
- [ ] Unit (fake transport; replies shaped as the SDK's
      tests/unit/test_verify.c `VERIFIED_TRUE` and its `{"verified":false}`
      case, the key record of test_keymgmt.c's get fixtures): a P-256 key,
      a DER signature from `b64:` -> one get, then exactly `{kid, msg,
      sign: <64-byte r || s>, alg: "SHA256WithECDSA"}` (the SDK's member
      order); the same signature
      as `--p1363` `file:` input sends the same body; a DER with r of 31
      bytes is left-padded to 32.
- [ ] Unit: `{"verified":false}` -> exit 3; a 200 without the boolean ->
      exit 1; a P-256 DER with a 33-byte r (after the sign byte) -> exit 3
      with no verify request; Ed25519 (64 B) and ML-DSA-65 (`--alg
      HashML-DSA-SHA256`, 32-byte input) send the ExDSA / ML-DSA bodies.
- [ ] Unit: each usage case (a DER with trailing bytes, a non-minimal
      INTEGER, `--sig sig.b64` unprefixed, `--p1363` on an Ed25519 key's
      selector given by `--alg`, an empty message) -> exit 2 with zero
      transport calls (the `--p1363`-on-a-key-type case after the get, no
      verify request).
- [ ] Unit: device 400 -> exit 1 (not 2) with the hint; 404 -> exit 1
      naming the KID; 409 -> exit 16; one acquisition for the get and the
      verify (`--mobile`: one confirmation).
- [ ] Unit: `sign` then `verify` through the same fake device (the sign
      reply's raw r || s re-encoded by `sign`, decoded by `verify`) sends
      the original r || s byte for byte.
- [ ] Live, CI (`live` job, every policy leg, `EHEMTEST` keys;
      test_sign_verify_live.c): `verify` accepts each of sign's output
      forms (b64:, hex:, file:) and `--p1363` -> exit 0; one changed
      message byte, another `--sigctx` or another key -> exit 3.
- [ ] Live, attended host reference (outside the C suite): `sign | verify`
      round trips on P-384 / P-521 / secp256k1, Ed448, ML-DSA-44 / 65 / 87
      (pure, with a context, HashML-DSA-SHA256) -> exit 0; a signature
      made locally (OpenSSL) under a key imported with `keys import` ->
      exit 0. Evidence so far: the round3-ops1 run on the hosted virtual
      HEM (2026-12-05: P-256/384/521, secp256k1, Ed25519, Ed448,
      ML-DSA-65 incl. HashML-DSA-SHA256 + --sigctx); the local-signature
      import case is open.
