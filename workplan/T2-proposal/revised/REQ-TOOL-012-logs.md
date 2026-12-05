---
id: REQ-TOOL-012
title: hem-tool logs - audit log listing, download, and a verified log-key proof
status: draft
priority: should
revision: 3   # 2026-12-05: hem-tool 2.0 (SDK 2.0.0-rc1, firmware 1.3.x) - logs key sends a fresh host challenge and verifies the proof locally (exit 3 when it does not verify); logs list pages with offset / limit and shows the current session; logs get of the open file is exit 16; log format v2. Critique pass the same day: exit-codes.json per subcommand, depends_on 033 / 037. Meaning change -> draft. Rev 2 = 2026-10-27 (STEP-T1-010): moved from encedo-hem-c-api at 1.2.0, text unchanged
source: user decision 2026-12-05 (scope "Everything bound": "logs key with the challenge + local verify"); user decision 2026-07-17 (M7 tool set, the origin of the command); encedo-hem-c-api 2.0.0-rc1 include/ehem/logger.h - ehem_logger_list(ctx, offset, limit, out) and ehem_logger_page (total = downloadable files only, `current` = the open file of this power-up), ehem_logger_get (8 hex digits, 409 -> EHEM_ERR_STATE "log file in use by the current session", format v2), ehem_logger_key_challenge (32..64-byte caller challenge, the echo checked) and ehem_logger_key_verify (Ed25519 over "encedo-logger-key:v1:" || nonce, EHEM_OK / EHEM_ERR_VERIFY_FAILED, no I/O; "it does NOT prove that key belongs to a genuine Encedo device"), SDK REQ-SYS-009 / REQ-SYS-020 / REQ-SYS-021
depends_on: ["REQ-TOOL-032", "REQ-TOOL-033", "REQ-TOOL-037"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#3-the-cli"]
---

# hem-tool logs - audit log listing, download, and a verified log-key proof

`hem-tool logs list`, `hem-tool logs get ID [--out FILE]` and `hem-tool
logs key [--challenge HEX]` SHALL list the device's downloadable audit-log
files, download one verbatim, and obtain the device log key with a proof
over a fresh challenge that hem-tool itself verifies before reporting it
valid.

- **`logs list`:** walks every page (offset advancing by each page's
  count until the device's `total`), prints one 8-hex id per line on
  stdout and a `total: N` footer on stderr, plus `current session: <id>
  (open - downloadable after the next power-up)` on stderr when the
  device names it (the open file is never in the list).
- **`logs get ID`:** `ID` is exactly 8 hex digits (else exit 2, nothing
  sent); the file is written verbatim to stdout or `--out FILE`
  (binary-safe). The content is the firmware's log format v2 - a `#
  <firmware name>` line, then `seq|ts|type|result|subject|data|sig` lines
  each signed by a per-file Ed25519 key that the header line certifies
  with the device log key; hem-tool does not verify the file. The open
  file of the current session -> exit 16 with "download it after the next
  power-up" (REQ-TOOL-032); an unknown id -> exit 1.
- **`logs key`:** draws a 32-byte challenge from the host operating
  system's random generator - or takes `--challenge HEX` (32..64 bytes,
  64..128 hex digits; not a secret), e.g. a value an auditor chose - has
  the device sign it, and verifies locally that the signature is the log
  key's Ed25519 signature over `encedo-logger-key:v1:` followed by the
  challenge. Output, one labelled base64 line each on stdout: `key:`,
  `nonce:` (the challenge), `nonce_signed:`, then `proof: valid (fresh
  challenge, <n> bytes)`. A signature that does not verify prints
  `proof: INVALID` and exits **3**. The stderr hint states the limit of
  the proof: it shows the device holds the private half of this key now,
  not that the key belongs to a genuine Encedo device (attestation).
- **EPA builds:** `logs list` / `logs get` answered 404 -> "not available
  on this device (EPA build)", exit 1; `logs key` works on both builds
  (a 404 there is a plain failure, not the EPA message).
- **Auth:** scope `logger:get` (one login / push, REQ-TOOL-033).
- **Exit codes:** 0 success; 1 device / SDK error (a device 400 included,
  REQ-TOOL-037); 2 usage; **3** `logs key`: the proof did not verify;
  plus the common codes (13 / 14 / 15 / 16).
  `conformance/exit-codes.json` replaces the family key `"logs": {}` by
  one key per subcommand: `"logs list": {}`, `"logs get": {}`, `"logs
  key": {"3": "the device's log-key proof over the challenge did not
  verify"}` (2.0.0 is a major, so the key rename is allowed).
- **`--challenge`** keeps its hex form (it is outside the BYTES rule of
  REQ-TOOL-040).

**Rationale:** the device-chosen nonce of the old `logs key` is
replayable, and rev 2 left the check to the user ("verify externally")
because the verify was not public API then. SDK 2.0 offers the challenge
form and a public local verify, so the tool can prove in one command
that the device holding the log key is the one answering now - the
precondition for trusting the per-file keys of the v2 logs. A host
challenge (not the device's own random) keeps the freshness in the
verifier's hands; `--challenge` lets a third party bind the proof to its
own value and makes the known-answer test possible.

**Acceptance criteria:**
- [ ] Unit (fake transport, the RFC 8032 TEST 1 vectors of the SDK's
      tests/unit/test_logger_storage.c - `SEQ64_REPLY` of
      `test_logger_key_challenge_then_verify`): `logs key --challenge
      000102...3f` (64 bytes) requests `/api/logger/key/<base64url>`,
      prints the four lines with `proof: valid`, exits 0.
- [ ] Unit: the same reply with one signature bit flipped -> `proof:
      INVALID`, exit 3; a reply echoing another nonce -> exit 1 (the SDK's
      echo check); `--challenge` of 31 or 65 bytes, odd length or non-hex
      -> exit 2, nothing sent.
- [ ] Unit: without `--challenge` the request carries 32 bytes (43
      base64url characters) and two runs send different challenges (the
      host random source; a test seam may fix it).
- [ ] Unit: `logs list` over two pages (`offset` 0 then 2, `total` 3,
      `current` set) prints three ids, `total: 3` and the current-session
      line on stderr.
- [ ] Unit: `logs get` of a 409 -> exit 16 with the power-up hint; `logs
      get 1234` -> exit 2 with zero requests; 404 on list -> the EPA
      message, exit 1; `logs key` 404 -> exit 1 without the EPA message.
- [ ] Registry: `logs key --challenge`, exit 3 and the proof's limit in
      the help; `logs get` describes format v2.
- [ ] `conformance/exit-codes.json` has `logs list`, `logs get` and `logs
      key` (3) and no `logs` key; the C copy passes `conformance_sync`.
- [ ] Live (virtual HEM, firmware `v1.3.1-sim`, which signs the labelled
      challenge - FW-1.3.1-DIFFERENCES.md row `GET /api/logger/key/{nonce}`):
      `logs key` -> `proof: valid`, exit 0; `logs list` prints ids; `logs
      get` of a listed id starts with `# Encedo nGINE FW v1.3.1-sim`;
      `logs get <current>` exits 16.
- [ ] Attended (physical PPA on firmware 1.3.x): `logs key` -> `proof:
      valid`; recorded here.
