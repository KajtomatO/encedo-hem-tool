---
id: REQ-TOOL-065
title: hem-tool attest token - request a signed attestation token (device, login, optionally a key with proof of possession), marked UNVERIFIED
status: draft
priority: should
revision: 1   # 2026-12-05 round-3 review: the Live criterion split into what the CI `live` suite proves (c/tests/integration, backend-free: device-to-device round trips) and an attended host-reference criterion (a local computation outside the C tests, still open unless evidence is named); 2026-12-05: drafted for hem-tool 2.0.0 (second set of user decisions, (a))
source: user decision 2026-12-05, second set (a) ("attest (attestation dump - unverified unless the SDK offers verification helpers; say so in help)"); encedo-hem-c-api 2.0.0-rc1 include/ehem/system.h ehem_system_attest / ehem_attest_params / ehem_attest_pop / ehem_attest_token (SDK REQ-SYS-019: nonce 32..64 bytes, aud 1..64 printable ASCII; kid optional - with it scope exactly keymgmt:use:<kid> and HTTPS only, without it the any-token rule; include_metadata and pop need kid; pop NONE / SIGNATURE (no arg) / ECDH (1..70 B verifier ephemeral public key) / KEM (1..1568 B ciphertext) / HPKE (1..1568 B enc); the reply a compact JWS with header / payload decoded; "NOT VERIFIED (a backlog item)" and the list of verifier checks; 400 / 403 / 409 / 418 / 500 atecc_6); docs/FW-1.3.1-DIFFERENCES.md rows "POST /api/system/config/attestation"
depends_on: ["REQ-TOOL-064", "REQ-TOOL-018", "REQ-TOOL-019", "REQ-TOOL-020", "REQ-TOOL-029", "REQ-TOOL-031", "REQ-TOOL-032", "REQ-TOOL-033", "REQ-TOOL-037", "REQ-TOOL-039", "REQ-TOOL-040"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#3-the-cli"]
---

# hem-tool attest token - a signed attestation token, UNVERIFIED

hem-tool SHALL provide an `attest token` subcommand that has the device
sign an attestation token for a verifier's nonce and audience - about the
device and the login, and with a KID about that key, optionally with a
proof that the device holds its private part - and prints the token and
its decoded parts, stating on every run and in its help that hem-tool
verifies none of it.

- **Synopsis:** `attest token [KID [--metadata] [--pop METHOD [--pop-arg
  FILE]]] --aud AUD [--nonce BYTES]`.
- **`--aud AUD`** (required): the verifier's identifier, 1..64 printable
  ASCII characters. **`--nonce BYTES`** (REQ-TOOL-040, 32..64 bytes): the
  verifier's challenge; omitted, hem-tool draws 32 bytes from the host's
  operating-system random generator and prints them (`nonce:` line) so
  the verifier can compare.
- **`KID`** (optional): the token gets the key's block (type, public key,
  modes); `--metadata` adds its label and descr. `--pop METHOD`:
  `signature` (SECP* with ExDSA, Ed25519, Ed448, ML-DSA; no argument),
  `ecdh` (`--pop-arg` = the verifier's ephemeral public key on the key's
  curve, 1..70 bytes raw), `kem` (`--pop-arg` = an ML-KEM ciphertext to
  the key, 1..1568 bytes), `hpke` (`--pop-arg` = the `enc` of an
  export-only HPKE context to the key, 1..1568 bytes). The method must fit
  the key (the device's 400 otherwise).
- **Output** (stdout, ASCII): `jwt: <the compact JWS>`, `header: <the
  decoded JOSE header JSON>`, `payload: <the decoded payload JSON>`, and
  `nonce: <hex>` when hem-tool drew it; a non-ASCII byte in the JSON is
  written as a `\uXXXX` escape (REQ-TOOL-029).
- **UNVERIFIED:** every run prints one stderr line `note: UNVERIFIED -
  hem-tool checks neither the token's ES256 signature nor its claims nor
  the proof of possession` and the help lists what a verifier checks
  (alg ES256, typ `encedo-attest+jwt`, the signature with the header jwk,
  the jwk against the attestation certificate - `attest show` - iss, its
  own aud and nonce, exp = iat + 300, the assurance, the pop).
- **Auth:** any bearer. Without `KID` the device takes any valid token
  (the one cached, else one `keymgmt:search` acquisition) and plain
  `http://` works; with `KID` the scope is exactly `keymgmt:use:<KID>`
  and an `http://` URL is exit 2, nothing sent. One login or one push.
- **Exit codes:** 0 printed; 2 usage (a missing or malformed `--aud`, a
  nonce outside 32..64 bytes, a REQ-TOOL-040 refusal, a malformed KID,
  `--metadata` / `--pop` without KID, an unknown METHOD, `--pop-arg` with
  `signature` or missing with the other methods, an unreadable `--pop-arg`
  file or one over the method's cap, KID with an `http://` URL - before
  any request); 1 runtime (a device refusal, a 400 included - the message
  then names the likely cause: the PoP method or argument does not fit
  the key, or pop on an unknown, symmetric or public-only key; a 403
  naming the exact-scope rule; a 500 `atecc_6` - the token signing
  failed; a protocol error); 13 / 14 the `--mobile` outcomes; 15 / 16 the
  common firmware / device-state codes.

**Rationale:** the token form of the attestation user decision 2026-12-05
(second set). A verifier (a cloud service admitting a device, a peer
trusting a device-held key) issues nonce and aud; the tool is the
operator's way to obtain the token for it. Drawing the nonce from the
host when none is given keeps ad-hoc use simple without pretending that a
self-chosen nonce proves freshness to anyone else (the help says so). The
PoP methods pass the verifier's bytes through; computing or checking the
proof is the verifier's, which is why the output is marked UNVERIFIED.

**Acceptance criteria:**
- [ ] Unit (fake transport; replies shaped as the SDK's
      tests/unit/test_attest.c `test_attest_device_only` /
      `test_attest_kid_bodies`): `attest token --aud v --nonce hex:<32 B>`
      sends exactly `{nonce, aud}` and prints `jwt:`, `header:`,
      `payload:` as scripted; `KID --metadata --pop signature` adds `kid`,
      `include_metadata: true`, `pop_args: {}`; `--pop ecdh --pop-arg F`
      `pop_args: {verifier_eph_pub}`; no `--nonce` -> 32 bytes from the OS
      random hook, sent and printed; the UNVERIFIED line on stderr.
- [ ] Unit: each usage case above -> exit 2 with zero transport calls (the
      OS random hook not called for a refused run).
- [ ] Unit: 400 -> exit 1 (not 2) with the PoP hint; 403 -> exit 1 naming
      the scope rule; 500 `atecc_6` -> exit 1; 409 -> exit 16; one
      acquisition (with KID scope `keymgmt:use:<KID>`; without, one
      `keymgmt:search` when nothing is cached).
- [ ] Live, CI (`live` job, every policy leg; test_attest_live.c):
      `attest token --aud` prints the jwt / header / payload lines and the
      host-drawn `nonce:` (64 hex digits), the payload naming the aud; with
      `--nonce` no `nonce:` line; with an `EHEMTEST` SECP256R1 `ExDSA` KID,
      `--metadata` and `--pop signature` the payload carries the kid and a
      pop member; UNVERIFIED on stderr.
- [ ] Live, attended host reference (outside the C suite): the
      device-only token's ES256 signature verifies locally with the header
      jwk and its aud / nonce echo the inputs; the payload's pop.signature
      verifies locally over the canonical input; an unknown KID with
      `--pop signature` -> exit 1. Open (no run yet).
