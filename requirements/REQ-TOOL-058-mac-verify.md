---
id: REQ-TOOL-058
title: hem-tool mac verify - check a MAC with a device key; the verdict in the exit code
status: draft
priority: should
revision: 1   # 2026-12-05 round-3 review: the Live criterion split into what the CI `live` suite proves (c/tests/integration, backend-free: device-to-device round trips) and an attended host-reference criterion (a local computation outside the C tests, still open unless evidence is named); 2026-12-05: drafted for hem-tool 2.0.0 (second set of user decisions, (a))
source: user decision 2026-12-05, second set (a) ("mac (HMAC generate / verify)"); encedo-hem-c-api 2.0.0-rc1 include/ehem/crypto.h ehem_hmac_verify (SDK REQ-OPS-005: ehem_hmac's key flows and alg rules; mac 1..EHEM_HMAC_MAC_MAX 64 bytes, another length is a mismatch; constant-time compare; EHEM_OK only on {"verified": true}, EHEM_ERR_VERIFY_FAILED on false - in the ECDH-derived modes also every key or ECDH failure; mode 0: kid not found or a non-HMAC symmetric key -> 404 -> EHEM_ERR_NOT_FOUND)
depends_on: ["REQ-TOOL-057", "REQ-TOOL-018", "REQ-TOOL-019", "REQ-TOOL-020", "REQ-TOOL-031", "REQ-TOOL-032", "REQ-TOOL-033", "REQ-TOOL-037", "REQ-TOOL-039", "REQ-TOOL-040"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#3-the-cli"]
---

# hem-tool mac verify - check a MAC with a device key

hem-tool SHALL provide a `mac verify KID` subcommand that has the device
check one MAC over one message with the key flow of `mac gen`
(REQ-TOOL-057) and reports the verdict by its exit code.

- **Synopsis:** `mac verify KID --mac BYTES [--hash H] [--peer-kid KID2 |
  --peer-pub FILE] [--in FILE]`.
- **Inputs:** the message from `--in FILE` or stdin (1..2048 bytes);
  the MAC by the REQ-TOOL-040 rule, 1..64 bytes - `b64:` / `hex:` /
  `file:` take the three forms `mac gen` prints; the key flow, `--hash`
  and the peer exactly as `mac gen`.
- **Output:** a match prints `mac: valid` on stdout, exit 0; a mismatch
  prints `mac: NOT valid` on stderr, exit 3. Only the device's
  `{"verified": true}` is a match. With a peer, the device also answers
  `false` when it could not compute a MAC at all (a missing or unsuitable
  key or peer) - the mismatch message says so in that flow.
- **Auth:** any bearer; one scope, `keymgmt:use:<KID>`; HTTPS only.
- **Exit codes:** 0 match; 3 no match; 2 usage (`mac gen`'s cases, plus a
  missing `--mac`, a REQ-TOOL-040 refusal, a MAC over 64 bytes); 1
  runtime (a device refusal, a 400 included; without a peer a key not
  found or not an HMAC key - the device's 404 - naming the KID; a reply
  without the boolean); 13 / 14 the `--mobile` outcomes; 15 / 16 the
  common firmware / device-state codes.

**Rationale:** the verify half of user decision 2026-12-05 (second set):
the device compares in constant time, so a host checking a MAC under a
device key never sees the key or the expected tag. Exit 3 is the
cryptographic "no", as for `verify`, `hpke open` and `otp verify`.

**Acceptance criteria:**
- [ ] Unit (fake transport; the SDK's tests/unit/test_hmac.c
      `VERIFIED_TRUE` and its `false` / no-boolean replies): `mac verify KID
      --mac b64:...` sends exactly `{kid, msg, mac}` (no `alg`); with
      `--peer-pub F --hash SHA2-256` the peer and `alg` members follow;
      `true` -> exit 0 and `mac: valid`; `false` -> exit 3; no boolean ->
      exit 1.
- [ ] Unit: a missing `--mac`, `--mac` unprefixed, a 65-byte `--mac`, and
      `mac gen`'s usage cases -> exit 2 with zero transport calls.
- [ ] Unit: 404 without a peer -> exit 1 naming the KID; 400 -> exit 1;
      409 -> exit 16; one acquisition.
- [ ] Live, CI (`live` job, every policy leg; test_ecdh_mac_live.c):
      `mac gen` output fed back via `hex:` -> `mac: valid`, exit 0; one
      flipped bit -> `mac: NOT valid`, exit 3; with a peer, `mac verify`
      on B accepts A's MAC.
- [ ] Live, attended host reference (outside the C suite): `b64:` and
      `file:` (the `--raw` file) forms -> exit 0; the derived flow with a
      local X25519 peer verifies a locally computed HMAC-SHA256(Z, msg) ->
      exit 0. Evidence: the round3-ops1 run on the hosted virtual HEM
      (2026-12-05: b64: / hex: / file: round trips, a local MAC verified,
      flipped -> 3), a one-off python driver.
