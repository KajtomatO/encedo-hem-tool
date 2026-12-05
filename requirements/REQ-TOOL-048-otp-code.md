---
id: REQ-TOOL-048
title: hem-tool otp code - print the HOTP / TOTP code of a device SHA1 key
status: draft
priority: should
revision: 1   # 2026-12-05: drafted for hem-tool 2.0.0 (SDK 2.0.0-rc1), OTP + SYSTEM group; critique pass the same day: language-neutral wording, the --time / --timeout distinction in the help
source: user decision 2026-12-05 (hem-tool 2.0.0 on encedo-hem-c-api 2.0.0-rc1, scope "Everything bound" - new commands for HOTP/TOTP); encedo-hem-c-api 2.0.0-rc1 include/ehem/crypto.h ehem_otp_params, ehem_otp_generate, EHEM_OTP_CODE_SIZE (SDK REQ-OPS-012, POST /api/crypto/hmac/otp, firmware 1.3.1), docs/FW-1.3.1-DIFFERENCES.md rows "POST /api/crypto/hmac/otp" (compute and verify, device clock, large steps)
depends_on: ["REQ-TOOL-031", "REQ-TOOL-032", "REQ-TOOL-033", "REQ-TOOL-037", "REQ-TOOL-050"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#3-the-cli"]
---

# hem-tool otp code - print the HOTP / TOTP code of a device SHA1 key

`hem-tool otp code KID [--counter N | [--time T|now] [--period S]]
[--digits 6|8]` SHALL print on stdout exactly one line holding the
one-time code the device computes with its stored `SHA1` key KID - HOTP
(RFC 4226) when `--counter N` is given, TOTP (RFC 6238) otherwise - and
nothing else on stdout.

- **The seed never leaves the device:** the device computes HMAC-SHA1 over
  the counter or the time step and truncates it; hem-tool only passes the
  parameters. KID names a `SHA1` key: one from `otp
  derive` (REQ-TOOL-050, a seed a peer can reproduce) or `keys gen SHA1`
  (a random seed no one outside the device knows).
- **Parameters** (all checked before any request; a violation is exit 2
  with zero requests):
  - `--counter N` - HOTP with the moving factor N, a decimal integer
    0..2^53-1. Not combinable with `--time` or `--period`.
  - `--time T` - TOTP at the Unix time T (decimal seconds, 0..2^53-1);
    `--time now` - the host's current Unix time. Without `--time` the
    device clock counts: it must be set (a check-in sets it).
  - `--period S` - the TOTP step length, 15..300 s; absent = the device
    default, 30 s.
  - `--digits 6|8` - absent = the device default, 6.
  - KID - exactly 32 hex characters.
- **Output:** stdout `<code>` (exactly 6 or 8 decimal digits, leading
  zeros kept) and a newline; stderr one line naming what the code is for:
  `HOTP counter N` or `TOTP step T (period P s, time T|device clock)`.
  The code never appears on stderr; the tool wipes its copy after
  printing.
- **Auth:** any bearer (passphrase or `--mobile`); one scope,
  `keymgmt:use:<KID>` - one login or one push (REQ-TOOL-033). The route
  is HTTPS only: an `http://` URL is refused before any request (exit 2,
  REQ-TOOL-037).
- **Outcomes:** 0 the code printed; 1 a key that is not `SHA1` (the
  device's 400, REQ-TOOL-037), an unknown KID (404), a device failure
  (406 / 500), or a reply the SDK refuses (a code of the wrong length, or
  a step other than the one requested - possible on firmware 1.3.1 for
  counters / steps above 2^31-1); 16 the device state forbids it
  (REQ-TOOL-032) - for a TOTP on the device clock the extra line `the
  device clock is not set - run hem-tool checkin, or pass --time now`;
  2 / 13 / 14 / 15 as for every command.
- `conformance/exit-codes.json` gains `"otp code": {}`.

**Rationale:** firmware 1.3.1 adds HOTP / TOTP on a device-held seed and
SDK 2.0 binds it; the user chose to expose every new binding. A code on
stdout alone makes the command usable in scripts (`CODE=$(hem-tool otp
code KID)`), which is the reason the step goes to stderr. The device
clock is the default because a TOTP verifier built on the HEM normally
trusts the device's time (`trusted_ts`); `--time now` covers a host whose
clock is the better one, `--time T` reproduces test vectors. HOTP is
selected by the presence of its one required parameter, so there is no
mode flag that could contradict the other options.

**Acceptance criteria:**
- [ ] Unit (fake transport; the request / reply shapes of the SDK's
      tests/unit/test_otp.c `test_otp_generate_bodies`): `otp code KID`
      sends exactly `{"kid":"<KID>","mode":"TOTP"}` to `POST
      /api/crypto/hmac/otp`; the reply `{"code":"287082","step":59321000}`
      gives stdout exactly `287082\n` and exit 0.
- [ ] Unit: `--time 1111111109 --period 60 --digits 8` sends
      `{"kid":"<KID>","mode":"TOTP","digits":8,"period":60,"time":1111111109}`;
      the reply `{"code":"04193056","step":18518518}` gives stdout
      `04193056\n`.
- [ ] Unit: `--counter 0` sends `{"kid":"<KID>","mode":"HOTP","counter":0}`;
      the reply `{"code":"755224","step":0}` (RFC 4226 appendix D) gives
      stdout `755224\n`.
- [ ] Unit: `--time now` sends a `time` between the host clock read
      before and after the run.
- [ ] Unit: each of `--counter 1 --time 5`, `--counter 1 --period 30`,
      `--digits 7`, `--period 14`, `--period 301`, `--counter
      9007199254740992`, `--counter -1`, `--counter 12x`, `--time
      yesterday` and a 31-character KID exits 2 with no request after the
      firmware check.
- [ ] Unit: a 400 reply exits 1 with "rejected"; a 404 exits 1 naming the
      KID; a 409 on a device-clock TOTP exits 16 with the "checkin" line
      (the shape of test_otp.c `test_otp_device_clock_409`); the reply
      `{"code":"755224","step":1}` to `--counter 0` exits 1 with empty
      stdout.
- [ ] Unit: on success stderr does not contain the code.
- [ ] Unit: `--mobile` sends one `ext/request` with the scope
      `keymgmt:use:<KID>`; an `http://` URL exits 2 with no request
      after the firmware check.
- [ ] Registry: the per-command help names the parameters, the device
      clock default, the `keys gen SHA1` / `otp derive` origins of a seed,
      and that `--time` (the TOTP time) is not the shared `--timeout` (the
      mobile wait) (REQ-TOOL-020); 7-bit ASCII (REQ-TOOL-029).
- [ ] `conformance/exit-codes.json` lists `otp code`; the C copy passes
      `conformance_sync` (REQ-TOOL-030).
- [ ] Live (virtual HEM, integration; backend-free - hem-tool's tests
      carry no crypto library, the byte-exact RFC check is the SDK's
      test_otp_live): on the seed of the REQ-TOOL-050 live case, `otp
      code --time 59` equals `otp code --counter 1`, `otp code --time
      1111111109 --period 60` equals `otp code --counter 18518518`, and
      each 6-digit code equals the last 6 digits of the same request
      with `--digits 8` (RFC 4226 truncation).
- [ ] Attended (physical device, firmware 1.3.x, after `hem-tool
      checkin`): a device-clock TOTP whose stderr step is within one step
      of floor(host time / 30); recorded here.
