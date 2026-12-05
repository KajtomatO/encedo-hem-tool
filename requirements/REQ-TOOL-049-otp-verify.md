---
id: REQ-TOOL-049
title: hem-tool otp verify - check a HOTP / TOTP code read from stdin, exit 3 on no match, 4 on a replay
status: draft
priority: should
revision: 2   # 2026-12-05 (second set of user decisions, (b)): rationale wording only - `--passphrase` removed, not deprecated. No meaning change. Rev 1 = 2026-12-05: drafted for hem-tool 2.0.0 (SDK 2.0.0-rc1), OTP + SYSTEM group
source: user decision 2026-12-05 (scope "Everything bound" - new commands for HOTP/TOTP; "never a secret on the command line"); encedo-hem-c-api 2.0.0-rc1 include/ehem/crypto.h ehem_otp_verify, EHEM_OTP_WINDOW_MAX (SDK REQ-OPS-012: window always sent, {"verified":false} -> EHEM_ERR_VERIFY_FAILED, "REPLAY PROTECTION IS THE HOST'S: the device keeps no replay state"), docs/FW-1.3.1-DIFFERENCES.md row "POST /api/crypto/hmac/otp (new in 1.3.1) - compute and verify"
depends_on: ["REQ-TOOL-048", "REQ-TOOL-032", "REQ-TOOL-033", "REQ-TOOL-037"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#3-the-cli"]
---

# hem-tool otp verify - check a HOTP / TOTP code read from stdin, exit 3 on no match, 4 on a replay

`hem-tool otp verify KID [--counter N | [--time T|now] [--period S]]
[--digits 6|8] [--window W] [--last-step M] [--in FILE]` SHALL check one
HOTP / TOTP code, read from standard input or `--in FILE` and never from
a command-line argument, against the device's `SHA1` key KID within the
window, and exit 0 only when the device reports a match at a step above
`--last-step` (when given).

- **Parameters:** `--counter`, `--time`, `--period`, `--digits` and KID as
  `otp code` (REQ-TOOL-048), with the same exit-2 checks. `--window W`
  (0..10, default 1): TOTP accepts the steps T-W..T+W (never below 0),
  HOTP the counters N..N+W (look-ahead). The window is always sent.
- **The code:** the first line of stdin (or of FILE), its trailing CR /
  LF removed; it must be exactly 6 decimal digits (8 with `--digits 8`),
  else exit 2 with nothing sent. When stdin is a terminal the tool
  prompts `OTP code: ` on stderr and reads without echo where the
  platform allows (as the passphrase prompt). The tool wipes its copy
  after the request.
- **Match:** stdout exactly one line `step: S` (the matching HOTP counter
  or TOTP step); stderr `code verified at TOTP step S` or `code verified
  at HOTP counter S - the next code is for counter S+1`. Exit 0.
- **No match** (the device's `{"verified":false}`): exit **3**, stderr
  `code does not match within the window`, stdout empty.
- **Replay** - the device keeps no replay state: a code verifies again as
  long as its step stays in the window. `--last-step M` (the step of the
  last code the caller accepted for this seed, 0..2^53-1) makes a match
  at a step S <= M exit **4**, stderr `code already used: step S is not
  after the last accepted step M`, stdout empty. The help says the
  caller stores the printed step and passes it next time.
- **Auth / transport:** as `otp code` - one scope `keymgmt:use:<KID>`
  (one login or one push), HTTPS only.
- **Other outcomes:** 1 a non-`SHA1` key (400), an unknown KID (404), a
  device failure (406 / 500), or a reply the SDK refuses (a match
  outside the requested window, a malformed `verified`); 16 the device
  state, with the device-clock line of REQ-TOOL-048; 2 / 13 / 14 / 15
  as for every command.
- `conformance/exit-codes.json` gains `"otp verify": {"3": "the code does
  not match within the window", "4": "--last-step: the code matched a
  step not after the last accepted one (a replay)"}`.

**Rationale:** verification is the half of OTP that lets the HEM act as
the verifier of a seed it shares with a token or an authenticator app.
The code is a credential: on the command line it would stay in the shell
history and the process list (the reason `--passphrase` was removed),
and an HOTP code stays usable until a later counter is accepted, so the
code comes from stdin or a file. Exit 3 for "no match" follows `hpke
open`'s "did not open". The SDK puts replay protection on the host; a CLI
keeps no per-seed state, so `--last-step` lets the caller supply it and
the tool applies the SDK's rule ("refuse a match whose step is not
larger") instead of every script re-implementing it.

**Acceptance criteria:**
- [ ] Unit (fake transport; the bodies of the SDK's tests/unit/test_otp.c
      `test_otp_verify_bodies_and_token_share`): `printf '94287082\n' |
      otp verify KID --time 59 --digits 8 --window 0` sends
      `{"kid":"<KID>","mode":"TOTP","digits":8,"time":59,"code":"94287082","window":0}`;
      the reply `{"verified":true,"step":1}` gives stdout `step: 1\n`,
      exit 0.
- [ ] Unit: `--counter 5` with stdin `123456` sends
      `{"kid":"<KID>","mode":"HOTP","counter":5,"code":"123456","window":1}`
      (the default window); the reply `{"verified":true,"step":6}` gives
      stdout `step: 6\n` and stderr naming counter 7 as the next.
- [ ] Unit (test_otp.c `test_otp_verify_results`): the reply
      `{"verified":false}` exits 3 with empty stdout; the reply
      `{"verified":true,"step":9}` to `--counter 5 --window 1` exits 1
      (the SDK refuses a step outside the window).
- [ ] Unit: `--last-step 6` with the reply `{"verified":true,"step":6}`
      exits 4; with `{"verified":true,"step":7}` exits 0 with `step: 7`.
- [ ] Unit: stdin `12345`, `1234567`, `12345a`, an empty stdin and a
      6-digit code with `--digits 8` each exit 2 with no request after
      the firmware check; `--window 11` exits 2; `--in` of a missing
      file exits 2.
- [ ] Unit: `otp verify KID 123456` (the code as an argument) is refused
      with exit 2 and a line saying the code is read from stdin or
      `--in`.
- [ ] Unit: neither stdout nor stderr contains the code in any outcome.
- [ ] `conformance/exit-codes.json` lists `otp verify` with 3 and 4; the
      C copy passes `conformance_sync` (REQ-TOOL-030).
- [ ] Live (virtual HEM, integration, on the REQ-TOOL-050 seed): the code
      `otp code --time 1111111109` prints verifies with `--time
      1111111109` (exit 0, its step) and again (exit 0 - no device replay
      state); with `--last-step` of that step it exits 4; the code of
      step T+1 exits 3 with `--window 0` and 0 with `--window 1`; the
      HOTP code of counter N+2 exits 3 with `--counter N --window 1`.
