---
id: REQ-TOOL-064
title: hem-tool attest show - dump the device attestation material and genuine token, marked UNVERIFIED
status: draft
priority: should
revision: 2   # 2026-12-05 doc check: the Output bullet no longer names an SDK function (language-neutral, REQUIREMENTS-MANAGEMENT section 3.3) - the C note moved to the Rationale; meaning unchanged. Rev 1 = 2026-12-05 round-3 review: the Live criterion split into what the CI `live` suite proves (c/tests/integration, backend-free: device-to-device round trips) and an attended host-reference criterion (a local computation outside the C tests, still open unless evidence is named); 2026-12-05: drafted for hem-tool 2.0.0 (second set of user decisions, (a))
source: user decision 2026-12-05, second set (a) ("attest (attestation dump - unverified unless the SDK offers verification helpers; say so in help)"); encedo-hem-c-api 2.0.0-rc1 include/ehem/system.h ehem_system_attestation / ehem_system_attestation_nonce / ehem_attestation_info (SDK REQ-SYS-011 / 018: crt_b64 / csr_b64 / key_b64 by build and signer state, genuine always present, <SKID>.<TS>.<SIG> or <nonce>.<SKID>.<TS>.<SIG>; the SDK requests "system:config" and needs a session - also on an uninitialised device; plain HTTP works; 409 / 500 with the atecc_* tags; "The SDK verifies no attestation signature: verification helpers are a backlog item"), ehem_cert_inspect (reads a base64 DER certificate's serial, subject CN and validity - structure only, no verification); docs/FW-1.3.1-DIFFERENCES.md rows "GET /api/system/config/attestation" (the virtual HEM's issuer and `hard` assurance are simulator artefacts; a playground without its attestation pair answers genuine only)
depends_on: ["REQ-TOOL-018", "REQ-TOOL-019", "REQ-TOOL-020", "REQ-TOOL-029", "REQ-TOOL-031", "REQ-TOOL-032", "REQ-TOOL-033", "REQ-TOOL-037", "REQ-TOOL-039", "REQ-TOOL-040"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#3-the-cli"]
---

# hem-tool attest show - the device attestation material, UNVERIFIED

hem-tool SHALL provide an `attest show` subcommand that fetches the
device's attestation material and a freshly signed genuine token - bound
to a caller challenge when one is given - and prints them as labeled
lines, stating on every run and in its help that hem-tool verifies none
of it.

- **Synopsis:** `attest show [--nonce BYTES]`.
- **`--nonce BYTES`** (REQ-TOOL-040, 32..64 bytes): the verifier's
  challenge; the genuine token is then bound to it
  (`<nonce>.<SKID>.<TS>.<SIG>`), and hem-tool checks that binding (the SDK
  does - a token not starting with the sent challenge is exit 1). Without
  it the nonce-less token (`<SKID>.<TS>.<SIG>`), which the help says can
  be replayed while valid.
- **Output** (stdout, ASCII, one `name: value` per line, absent members
  left out): `genuine: <token>`, `crt: <base64 DER certificate>`, `csr:
  <base64 DER PKCS#10>`, `key: <base64 DER SubjectPublicKeyInfo>` (PPA,
  chip not provisioned), and for a certificate the informative lines
  `crt-serial:`, `crt-subject-cn:`, `crt-valid: <not before> ..
  <not after>` read locally from the certificate (structure only: no
  issuer, no check). A
  reply with neither certificate nor CSR prints `genuine:` alone and a
  note on stderr.
- **UNVERIFIED:** every run prints one stderr line `note: UNVERIFIED -
  hem-tool checks no attestation signature or certificate chain; verify
  the genuine token's SIG with the crt / csr key before trusting it` and
  the help says the same, with what a verifier checks (SIG over SHA-256
  of the TS string, or of `<nonce>.<SKID>.<TS>`, with the P-256 key of
  the certificate; SKID = SHA-1 of that key). The help also says that a
  virtual HEM's material proves nothing about a secure element.
- **Auth:** any bearer (REQ-TOOL-019; the device checks no scope, the SDK
  requests `system:config`) - one login or one push. Plain `http://`
  works (the endpoint is not TLS-only). An uninitialised device cannot be
  asked (the SDK needs a session) - exit 1 with that reason.
- **Exit codes:** 0 printed; 2 usage (a REQ-TOOL-040 refusal, a nonce
  outside 32..64 bytes - before any request); 1 runtime (a device
  refusal; a 500 with its `atecc_*` tag named - the secure-element step
  that failed; an unbound token; a protocol error); 13 / 14 the
  `--mobile` outcomes; 15 / 16 the common firmware / device-state codes
  (16: a software install or disk format in progress, a self-test failure
  state, an EPA without its attestation key).

**Rationale:** user decision 2026-12-05 (second set): an attestation dump,
unverified because the SDK has no verification helper (its backlog item
13) and hem-tool keeps to the public SDK API. (C note: the `crt-*` lines
come from the SDK's `ehem_cert_inspect`, which reads the structure only.) The material is what a
verifier or the Encedo provisioning cloud consumes; one labeled line per
member, base64 DER, pipes into `openssl` with `sed`/`base64` (the help
gives the one-liners). Saying UNVERIFIED on every run - not only in the
help - keeps the output from being mistaken for a verdict, which matters
most on virtual HEMs whose tokens claim a `hard` assurance.

**Acceptance criteria:**
- [ ] Unit (fake transport; replies shaped as the SDK's
      tests/unit/test_attest.c nonce paths and test_config.c attestation
      replies): no option -> one `GET /api/system/config/attestation`,
      stdout `genuine:` and `crt:` exactly as scripted plus the three
      `crt-*` lines (serial, CN, validity of the scripted certificate); a reply with `csr` and `key` -> those lines; `--nonce
      hex:<32 B>` -> the base64url path and the bound token printed; the
      UNVERIFIED line on stderr in every case.
- [ ] Unit: `--nonce hex:<31 B>`, `--nonce hex:<65 B>`, `--nonce 00`
      (unprefixed) -> exit 2 with zero transport calls; a token not bound
      to the nonce -> exit 1.
- [ ] Unit: 409 -> exit 16; 500 with body `atecc_3` -> exit 1 naming the
      slot 1 key read; one acquisition (scope `system:config`).
- [ ] Live, CI (`live` job, every policy leg; test_attest_live.c): exit
      0, the `genuine:` line and, where the device sends them, `crt:` and
      its crt-* lines; `--nonce hex:` of 32 bytes is bound - exit 0;
      UNVERIFIED on stderr.
- [ ] Live, attended host reference (outside the C suite; the local
      playground with its generated attestation pair, the hosted module as
      it is): the genuine SIG verifies locally (python `cryptography`, raw
      r || s over SHA-256 of TS, the crt key) and SKID = SHA-1 of the key,
      with and without `--nonce`. Open (no run yet).
