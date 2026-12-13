# Known issues

What users of the released hem-tool binaries hit, and what was fixed when.
Device-side issues (firmware behaviour the SDK works around) are recorded in
the SDK's [KNOWN-ISSUES.md](https://github.com/KajtomatO/encedo-hem-c-api/blob/main/KNOWN-ISSUES.md);
this file covers the CLI. Entries tagged `[c]` concern the C implementation.
The entries from "FIXED in 1.2.0" on came with the sources from
encedo-hem-c-api at 1.2.0 (2026-10-27).

## OPEN `[c]` — hem-tool 2.0.0-rc: verified on the virtual HEM only

**Affected:** every `c-v2.0.0-rc<N>` (`c-v2.0.0-rc1` published
2026-12-05 on the SDK's 2.0.0-rc1; `c-v2.0.0-rc2`, on the SDK's final
2.0.0, next) used with a physical device on firmware 1.3.x.
**What was verified.** hem-tool 2.0 on SDK 2.0.0-rc1 (and, on 2026-12-13,
on the SDK's final 2.0.0) was tested on the
virtual HEM (hem-playground, firmware `v1.3.1-sim`): the unit suite, the
live `integration` and `disposable` labels on fresh local modules under
both device-policy legs, the integration label on the hosted development
module, and hand runs of every new command with the results checked
independently on the host. No physical firmware 1.3.x device has run it
yet; that run is part of the final 2.0.0 gate (user decision 2026-12-05).
**What the virtual HEM cannot show**, so the rc has it from unit tests
only:

- **exit 15** - the simulator always reports firmware 1.3.1, so the refusal
  of a firmware 1.2.x device (and of an unreadable version) is unit-tested
  only;
- **`cert-install` and `tls-recover` succeeding, and `recovery`'s
  certificate legs** - the playground gets no certificate from the cloud
  and refuses provisioning (its live cert-install test, label `physical`,
  skips there; run by hand it exits 3 "the cloud delivered no
  certificate");
- **`--mobile`, `ext pair`, `ext login`** - the phone app through the
  api.encedo.com broker has no simulator;
- **`reboot_required`** - the playground never asks for a reboot after an
  initialisation, so `init-device --reboot`'s reboot leg did not run live;
- **`status` fault lines** (key storage, logger, file system) were never
  induced; `attest token`'s assurance was always "hard";
- **Windows** - 2.0 has run there only in CI: the unit suite and, for
  rc1, the release job's asserts on the packaged binary; never against a
  device (no live leg).

**Expect on hardware** what the SDK lists in its KNOWN-ISSUES (at v2.0.0:
"2.0.0: the attended paths were not run on a physical 1.3.x device") and
docs/FW-1.3.1-DIFFERENCES.md: a few
refusals answer with other HTTP codes on a device than on the simulator,
so hem-tool's exit code for them may differ (1, 3 or 16 - e.g. `mac
verify` with a stored key of the wrong kind, `hpke seal` to a key that is
no KEM, a sign-in to a wiped device whose clock is not set); and a reboot,
a wipe or `defrag start` leaves a physical device unreachable for a while,
which `--wait` rides out.

## OPEN `[c]` — Firmware 1.2.2 devices: use hem-tool 1.3.0; the upgrade to 1.3.x wipes the device

**Affected:** devices on firmware 1.2.x. hem-tool 2.x supports firmware
1.3.0 and later and refuses an older (or unreadable) version with exit 15
and a message naming hem-tool 1.3.0; `status` still prints its report
first. **hem-tool 1.3.0 stays the release for firmware 1.2.2** (user
decision 2026-12-05; no maintenance branch). Upgrading a device from 1.2.2
to 1.3.x makes its key storage unreadable - every key, the TLS key and
certificate and the paired phones included - and the device serves no
HTTPS until it is wiped over `http://` and initialised again (the SDK's
KNOWN-ISSUES "Upgrading a device from firmware 1.2.2"). With hem-tool 2.x:
`hem-tool --url http://<host> wipe-device`, then `init-device` (or
`init-wizard`), then `tls-recover` as it says, then pair the phones again.
The device exports no private key: keys that must survive need a plan
before the upgrade.

## NOTE `[c]` — hem-tool 2.0.0 removes `--passphrase`, `--master-words`, `--master-secret-hex`

**Affected:** scripts written for hem-tool 1.x. 2.0.0 refuses each of the
three flags with exit 2 and a message naming the replacement, without
echoing the value: the passphrase from `EHEM_PASSPHRASE`, a hidden prompt
on the terminal, or `--mobile`; the master secret of `init-device` from
`EHEM_MASTER_WORDS`, `EHEM_MASTER_SECRET_HEX` or `--master-file FILE`
(user decision 2026-12-05). Other changes a 1.x script may meet: exit 16
where 1.x exited 1 for a device busy or in the wrong state; `random --kid`
refused (the device's generator needs no key); an option a command does
not take is exit 2; byte-string options need a `hex:` / `b64:` / `file:` /
`text:` prefix; a device URL without `https://` or `http://` is exit 2
with a message saying which is required (before: exit 1, "invalid URL or
options"); an empty answer at the passphrase prompt is sent to the device
(only `init-device` refuses it).

## NOTE `[c]` — The virtual HEM: simulator artefacts seen while testing 2.0

Not hem-tool defects, recorded so a test result is not misread
(hem-playground at the commit the CI pins, f475f49, 2026-12-05; the pin
`c740331` of 2026-12-13 changed no simulator code):

- A reboot, a wipe or `defrag start` answers again within about a second
  with no down gap; hem-tool's `--wait` accepts a lower uptime as the proof
  of a restart for this reason.
- A factory wipe keeps the audit-log files (they are still listed after
  the re-initialisation) and the module keeps its instanceid across wipes.
- After a factory wipe `status` over `http://` reports `https: no`, while
  the playground's front end keeps serving HTTPS.
- `reboot_required` is always "no"; the cloud delivers no certificate
  (`cert-install` exits 3 there).
- The self-test's `fragmented` / `freeslots` stay constant - read
  `defrag check`; the hosted module piles up deleted records between
  reclaims (hundreds after a day of test runs).
- A key keeps its list position after `keys update` (a device moves it to
  the end); do not rely on the list order.

## FIXED in 1.2.0 `[c]` — 1.1.0 `ext pair`: the new Encedo Auth app rejects the QR

**Affected:** `hem-tool ext pair` in 1.0.0 and 1.1.0. **Symptom.** The new
Encedo Auth app (2.0.0-dev.8 and later) scans the terminal QR and refuses:
"the pairing link served a different request than the code promised". The
Manager's QR pairs. **Cause.** The payload's `hash` is a commitment the
app verifies: it fetches `link`, hashes the `request` the broker serves and
compares. hem-tool sent the placeholder `"not_implemented_yet"`, which the
older app never checked. **Fix.** The payload is composed by the SDK
(`ehem_ext_qr_payload`, encedo-hem-c-api 1.2.0) with `hash` =
base64(SHA-256(request)) — pinned here as `conformance/qr-payload.json`
(REQ-TOOL-016). 1.0/1.1 users pair from the Manager or upgrade.

## FIXED in 1.2.0 `[c]` — 1.1.0 `ext pair` on Windows: the terminal QR is "a mess of chars"

**Affected:** `hem-tool.exe ext pair` in 1.0.0, 1.1.0 and the 1.2.0
candidates up to rc3, in every Windows console whose output code page is
the default OEM one. **Symptom.** Rows of letters and symbols instead of a
QR code, three per cell (`Γûê` in code page 437, `Ôľł` in 852). Output
redirected to a file, and every Linux terminal, were fine. **Cause.** The
render wrote UTF-8 half-block characters through stdio; a Windows console
decodes the bytes it receives in its OUTPUT code page, never UTF-8 unless
`chcp 65001` was run. **Fix.** When stdout is a console the rows are
written as UTF-16 through the console API (`WriteConsoleW`); a file or pipe
still receives the UTF-8 bytes. Other device strings hem-tool prints still
go through the code page: BACKLOG item 12.

## HISTORY `[c]` — 1.1.0 release hem-tool: a foreign libwolfssl crashed it, a missing libwolfssl.dll stopped it before `main`

The 1.0/1.1 binaries linked wolfSSL dynamically and the Linux one aborted
("stack smashing detected") when it loaded a system `libwolfssl.so.42`
other than the companion asset's; on Windows a missing `libwolfssl.dll`
stopped `hem-tool.exe` before its own code ran (exit `0xC0000135`). 1.2.0
added the SDK's library check (exit 12 with a message) and a delay-load
import on Windows. From hem-tool 1.3.0 the released binary is the one-file
build only — OpenSSL and libcurl linked in, no companion library — so
neither condition can arise; the SDK's check still guards a from-source
build against a mismatched library (REQ-TOOL-024).
