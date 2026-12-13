---
id: REQ-TOOL-008
title: hem-tool sign - sign a message with a device key (ECDSA, EdDSA, ML-DSA)
status: draft
priority: should
revision: 4   # 2026-12-13: the OPEN criterion decided - the user accepted the default of workplan/T2-proposal/DECISIONS-TO-CONFIRM.md item 6 ("Rest is accepted."): DER stays the default ECDSA output, --p1363 gives raw r||s; the criterion is ticked on the unit test that shows it; no behaviour change. Rev 3 = 2026-12-05: hem-tool 2.0 (SDK 2.0.0-rc1, firmware 1.3.x) - ML-DSA keys sign (their modes through --alg), --deterministic ECDSA, the prehashed ECDSA selector documented, the ECDSA output form (DER default as 1.x, --p1363 for raw r||s - an OPEN user decision), statuses per REQ-TOOL-032 / 037. Meaning change -> draft, section 6.2 impact to run before approval. Rev 2 = 2026-10-27 (STEP-T1-010): moved from encedo-hem-c-api at 1.2.0, text unchanged
source: user decision 2026-07-16 (M4 decomposition: add hem-tool sign and keys pub); user decision 2026-12-05 (scope "Everything bound": "sign with ML-DSA modes and deterministic / prehashed ECDSA"); encedo-hem-c-api 2.0.0-rc1 include/ehem/crypto.h - ehem_sign(ctx, kid, alg, msg, msg_len, sig_ctx, sig_ctx_len, flags, out) (EHEM_SIGN_DETERMINISTIC = RFC 6979 nonce, "det": true; EHEM_SIGN_ALG_ECDSA prehashed, msg = the digest 20..64 bytes, 32 / 48 / 64 with the flag; the output "raw r || s (IEEE P1363) ... 64 / 96 / 132 bytes"; 400 / 404 / 406 / 409 statuses), ehem_mldsa_sign(ctx, kid, mode, msg, msg_len, sig_ctx, sig_ctx_len, out) (EHEM_MLDSA_MODE_PURE "ML-DSA", _HASH_SHA256/384/512 "HashML-DSA-SHA256/384/512" with a 32 / 48 / 64-byte digest, _MU "ML-DSA-mu" with the 64-byte mu and no context; hedged signatures of 2420 / 3309 / 4627 bytes), include/ehem/keymgmt.h ehem_key_type_info.sig_len, docs/API-GUIDE.md "Migrating from 1.x" row "ECDSA signature format"; HEM-SDK-7 (sign); moved from encedo-hem-c-api (requirements/REQ-TOOL-008-sign.md at v1.2.0) by user decision 2026-10-27
depends_on: ["REQ-TOOL-001", "REQ-OPS-001", "REQ-KEY-003", "REQ-KEY-006", "REQ-TOOL-031", "REQ-TOOL-032", "REQ-TOOL-033", "REQ-TOOL-037"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#3-the-cli"]
---

# hem-tool sign - sign a message with a device key (ECDSA, EdDSA, ML-DSA)

hem-tool SHALL provide a `sign KID` subcommand that reads the message
from `--in FILE` or stdin (1..2048 bytes, binary-safe), has the device
sign it with the key KID - ECDSA or EdDSA, or ML-DSA for an ML-DSA key -
and writes the signature to stdout as padded base64 by default, `--hex`
for lowercase hex, `--raw` for the signature bytes alone.

- **Synopsis:** `sign KID [--alg ALG] [--deterministic] [--p1363] [--in
  FILE] [--sigctx STR] [--hex | --raw]`.
- **`--alg ALG`** is passed verbatim. It is an ExDSA selector
  (`SHA256WithECDSA`, `SHA384WithECDSA`, `SHA512WithECDSA`, `ECDSA`,
  `Ed25519`, `Ed25519ph`, `Ed25519ctx`, `Ed448`, `Ed448ph`) or, for an
  ML-DSA key, one of the ML-DSA modes (`ML-DSA`, `HashML-DSA-SHA256`,
  `HashML-DSA-SHA384`, `HashML-DSA-SHA512`, `ML-DSA-mu`), which selects
  the ML-DSA signing operation. Omitted, hem-tool reads the key's type
  (on the same per-key bearer) and uses the family's default:
  SECP256R1 / SECP256K1 `SHA256WithECDSA`, SECP384R1 `SHA384WithECDSA`,
  SECP521R1 `SHA512WithECDSA`, ED25519 `Ed25519`, ED448 `Ed448`, MLDSA44
  / 65 / 87 `ML-DSA` (pure); a family that cannot sign -> exit 1 naming
  the type, no sign request.
- **Prehashed input** - the host made the digest, the input file holds
  it: `--alg ECDSA` (20..64 bytes; exactly 32 / 48 / 64 with
  `--deterministic`), `--alg HashML-DSA-SHA256/384/512` (exactly 32 / 48
  / 64 bytes), `--alg ML-DSA-mu` (exactly 64 bytes, mu as FIPS 204
  defines it from the key's public key and the context). The help says
  so per selector.
- **`--deterministic`:** ECDSA with the RFC 6979 nonce - the same key and
  message always give the same signature. With an EdDSA selector it
  changes nothing (EdDSA is deterministic); with an ML-DSA mode it is
  refused (exit 2: the device's ML-DSA signatures are hedged - signing
  twice gives two different valid signatures).
- **ECDSA signature form:** by default DER (`SEQUENCE { r, s }`, the 1.x
  output, what OpenSSL verifies); `--p1363` prints the fixed-length raw
  `r || s` instead (64 / 96 / 132 bytes for P-256 or secp256k1 / P-384 /
  P-521 - the JWS, WebCrypto and PKCS#11 form). `--p1363` with a
  signature that is not ECDSA is exit 2 before the sign request. Other
  sizes: Ed25519 64, Ed448 114, ML-DSA 2420 / 3309 / 4627 bytes.
- **`--sigctx STR`:** the literal bytes of STR, 1..255 - the RFC 8032
  context for `Ed25519ctx` (required there), `Ed25519ph`, `Ed448`,
  `Ed448ph`, and the FIPS 204 context for `ML-DSA` and `HashML-DSA-*`;
  with `ML-DSA-mu` it is exit 2 (the context is inside mu).
- **Auth:** any bearer; one scope, `keymgmt:use:<KID>`, serves the type
  read and the signature - one login or one push (REQ-TOOL-033). HTTPS
  only (an `http://` URL is exit 2, nothing sent).
- **Exit codes:** 0 signed; 2 usage, nothing sent for the signature (no
  KID, an unreadable `--in`, an empty or over-2048-byte message, a
  digest of the wrong length for an ML-DSA prehash mode, `--sigctx` over
  255 bytes or with `ML-DSA-mu`, `--hex` with `--raw`, `--deterministic`
  with an ML-DSA mode, `--p1363` with a non-ECDSA signature, an
  `http://` URL); 1 runtime (the device's 400 - an algorithm that does
  not fit the key, an ECDSA digest of the wrong length, a key without
  ExDSA - REQ-TOOL-037; 404 naming the KID; 406; a family that cannot
  sign); the common 13 / 14 / 15 / 16.

**Rationale:** user decision at M4 decomposition (2026-07-16), extended
on 2026-12-05 to the signing features of firmware 1.3.x: ML-DSA (the
post-quantum signature keys the device creates, which 1.x `sign` refused
as "no signing algorithm"), deterministic ECDSA (reproducible signatures
for test vectors and audit) and the prehashed `ECDSA` selector (messages
longer than 2048 bytes, PKCS#11 `CKM_ECDSA` style). Reusing `--alg` for
the ML-DSA modes keeps one vocabulary flag: the device's literals, passed
verbatim, select the operation. SDK 2.0 returns ECDSA signatures as raw
`r || s`; keeping DER as the default leaves the bytes of every 1.x
script unchanged, and `--p1363` offers the raw form for JOSE / WebCrypto
consumers. The user kept DER as the default (2026-12-13, DECISIONS item
6).

**Acceptance criteria:**
- [x] DECIDED (user, 2026-12-13 - DECISIONS-TO-CONFIRM item 6
      accepted): the default ECDSA output is DER, as in 1.x; `--p1363`
      gives the raw `r || s` (not raw by default with `--der`). Shown by
      test_sign_tool.c `test_sign_ecdsa_der_output` (without `--p1363`
      the device's raw P-521 and P-256 signatures come out as DER, in
      base64, hex and raw) and `test_sign_p1363_and_deterministic`
      (`--p1363` prints the raw bytes; DER again without it). *(Was OPEN
      in rev 3, the default taken 2026-12-05.)*
- [ ] Unit (fake transport; the reply shape of the SDK's
      tests/unit/test_sign.c `test_sign_body_and_decode`, a 64-byte raw
      P-256 signature): the default output is base64 of its DER encoding;
      `--p1363` gives base64 of the 64 raw bytes; `--raw` writes exactly
      the DER bytes, or with `--p1363` exactly 64 bytes.
- [ ] Unit (`test_sign_deterministic_body`): `--deterministic` adds
      `"det":true` to the sign body; without it the body has no `det`
      member.
- [ ] Unit (`test_sign_ecdsa_prehash_verbatim`): `--alg ECDSA` with a
      32-byte digest in `--in` sends those 32 bytes as the message.
- [ ] Unit (SDK tests/unit/test_pqc.c `test_mldsa_sign_and_verify_bodies`
      and `test_mldsa_mode_bodies`): an `ATT,PKEY,PQC,MLDSA65` key
      without `--alg` -> one `keymgmt/get`, then `POST
      /api/crypto/pqc/mldsa/sign` without a `mode` member, the 3309-byte
      signature printed; `--alg HashML-DSA-SHA256` with a 32-byte input
      sends `"mode":"HashML-DSA-SHA256"` and no get.
- [ ] Unit: `--alg ML-DSA-mu --sigctx x`, `--alg HashML-DSA-SHA384` with a
      32-byte input, `--alg ML-DSA --deterministic`, `--alg Ed25519
      --p1363`, `--hex --raw`, an empty message, 2049 bytes -> exit 2 with
      zero sign requests.
- [ ] Unit (`test_sign_shares_get_token`): without `--alg`, one token
      acquisition (`keymgmt:use:<KID>`) serves the get and the sign.
- [ ] Unit (`test_sign_device_errors`, `test_mldsa_sign_device_statuses`):
      400 -> exit 1 (not 2) with "rejected"; 404 -> exit 1 naming the KID;
      406 -> 1; 409 -> 16.
- [ ] Unit: a CURVE25519 key without `--alg` -> exit 1 naming the type,
      no sign request (carried over from rev 2).
- [ ] Live (virtual HEM, `EHEMTEST` keys ED25519, SECP256R1 with
      `ECDH,ExDSA`, MLDSA65): each signs with exit 0; the P-256 key with
      `--deterministic` twice gives identical output and without it two
      different outputs; `--p1363 --raw` is 64 bytes; MLDSA65 `--raw` is
      3309 bytes and two runs differ.
- [ ] Scripted, outside the C suite (the C tests carry no crypto
      library): the DER output of the P-256 key verifies with `openssl
      dgst -sha256 -verify` against `keys pub` material; recorded here.
- [x] (rev 1-2 record, firmware 1.2.2) fake-transport tests
      test_sign_tool (`--in` / stdin, `--hex` / `--raw`, the default-alg
      lookup, the non-signing family, the usage and device errors) and
      the M4 live demo of 2026-07-16 (Ed25519 and SHA256WithECDSA
      signatures verified with OpenSSL); re-run on SDK 2.0 is part of the
      rev 3 rework.
