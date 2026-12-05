---
id: REQ-TOOL-021
title: hem-tool init-device - personalise an uninitialised device
status: draft
priority: should
revision: 6   # 2026-12-05 (second set of user decisions): (b) --master-words and --master-secret-hex REMOVED (were DEPRECATED in rev 5): each is exit 2 naming EHEM_MASTER_WORDS / EHEM_MASTER_SECRET_HEX or --master-file; the passphrase from EHEM_PASSPHRASE or the hidden prompt, asked twice here (REQ-TOOL-067; --passphrase removed, REQ-TOOL-020 rev 6); (c) --disk0-size default = the device's / SDK's own default if the SDK can omit the value - it cannot (ehem_init_params.storage_disk0size REQUIRED > 0, and a PPA requires the cfg field), so the default stays 8388608 sectors, the one value the SDK itself personalises with, and the reason is recorded here; the two rev 5 OPEN criteria resolved. Meaning change -> draft. Rev 5 = 2026-12-05: hem-tool 2.0 (SDK 2.0.0-rc1, firmware 1.3.x) - outcomes re-mapped (already initialised = 409 + status read -> 3, other 409 -> 16, 406 = write failed -> 1 "retry"), local limits checked before traffic, --policy (REQ-TOOL-034), --disk0-size in sectors, the CSR written as PEM from the device's base64 DER, the wait for the post-init disk format, and the next steps naming tls-recover (firmware 1.3.x is HTTP-only after an init - this reverses the rev 3 hint removal and needs the user's confirmation); critique pass the same day: the master secret leaves the command line (--master-words / --master-secret-hex DEPRECATED, --master-file and EHEM_MASTER_SECRET_HEX added), the exit-codes.json 3 text owned here. Meaning change -> draft. Rev 4 = 2026-10-27 (STEP-T1-010): moved from encedo-hem-c-api at 1.2.0, text unchanged. Rev 3 = 2026-10-10: user decision "remove any hints about recovery"
source: user decision 2026-10-07 (M10: "add both init-device and wipe-device to the tool"; attended-only); user decision 2026-12-05, second set ((b) remove --master-words / --master-secret-hex / --passphrase, exit 2 naming the replacement; (c) "--disk0-size: default = the device's / SDK's own default - send no value when not given if the SDK allows omitting it ...; if the SDK cannot omit it, use the SDK-documented default and record why"); encedo-hem-c-api 2.0.0-rc1 tests/disposable/disposable_init.h EHEM_DISPOSABLE_DISK0_SECTORS 8388608 ("the non-identifying personalisation of the hosted development module"), src/proto_auth.c (storage_disk0size <= 0 refused before any I/O), tests/unit/test_init.c (0 and -1 refused), docs/FW-1.3.1-DIFFERENCES.md (the hosted module personalised with disk0 8388608 sectors); user decision 2026-12-05 (hem-tool 2.0 on firmware 1.3.x; "Everything bound" incl. --policy; exit 16); encedo-hem-c-api 2.0.0-rc1 include/ehem/auth.h ehem_device_init / ehem_init_params (local refusals: user / email > 63, hostname > 55, origin > 127 bytes, storage_mode outside {80,81,83,160,161,163}, disk0 <= 0, an unknown policy bit; `storage_disk0size` in SECTORS; `csr` base64 DER PKCS#10; "a PPA formats its disks in the background: until that ends every endpoint except ehem_system_status() and ehem_system_version() answers 409"), docs/API-GUIDE.md row ehem_device_init (409 + one status probe naming the cause; 406 "writing the configuration failed; the device stays uninitialised - retry with a new challenge"; 500 "the device may already be initialised - check ehem_system_status before retrying"; 400 -> ARG "cfg rejected"; 403 -> DEVICE "device RTC not set") and "Firmware compatibility" (after an init a PPA loads HTTPS only from the key storage: HTTP-only until ehem_tls_recover and a reboot); Encedo Manager assets/build.js initFinal (the client flow); rev 3: user decision 2026-10-10; moved from encedo-hem-c-api by user decision 2026-10-27
depends_on: ["REQ-AUTH-011", "REQ-AUTH-012", "REQ-SYS-003", "REQ-TEST-007", "REQ-TOOL-031", "REQ-TOOL-032", "REQ-TOOL-037", "REQ-TOOL-039", "REQ-TOOL-067"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#3-the-cli", "ARCHITECTURE.md#7-milestones"]
---

# hem-tool init-device - personalise an uninitialised device

`hem-tool init-device` SHALL initialise an uninitialised device: it
checks the inputs locally, checks the firmware (REQ-TOOL-031), runs a
check-in (the init endpoints demand a set RTC), fetches the init
challenge, derives the user key from the given passphrase, signs the
init request with the master key, posts it with the chosen
configuration and device policy, waits for the device's post-init disk
format, and prints what the device returned and the next steps.

- **Inputs:** the user passphrase via `EHEM_PASSPHRASE`, or else the
  hidden terminal prompt, asked twice and compared (REQ-TOOL-067) - it
  becomes the device's user password, not a credential here; the master
  secret - never on the command
  line - as a Manager-compatible 24-word BIP39 mnemonic via
  `EHEM_MASTER_WORDS`, or as 32 bytes in 64 hex digits via
  `EHEM_MASTER_SECRET_HEX` (scripted escape hatch), or from `--master-file
  FILE` (one line: the 24 words or the 64 hex digits, told apart by their
  form; the file is read, never echoed), or `--master-generate` (printed
  **once** with a keep-this warning; the master key can never be
  rotated). The 1.x flags `--master-words "w1 ... w24"` and
  `--master-secret-hex HEX` are **removed** in 2.0.0 (deprecated in the
  2.0 drafts): either one, in any spelling, is exit 2 with nothing sent
  and the value never echoed - `error: --master-words was removed in
  hem-tool 2.0.0 - set EHEM_MASTER_WORDS or use --master-file FILE` (for
  `--master-secret-hex`: `EHEM_MASTER_SECRET_HEX`) - REQ-TOOL-039's
  removed options; the master secret is the device's most sensitive
  value and a command line stays in the shell history and the process
  list. More than one master source -> exit 2. The `cfg`
  fields: `--user`, `--email`,
  `--hostname` (required), `--ip A.B.C.D/N` (default 192.168.7.1/24),
  `--storage-mode N` (one of 80, 81, 83, 160, 161, 163; default 81),
  `--disk0-size N` in **sectors** of 512 bytes (default 8388608 = 4 GiB;
  above the card's size the device takes the card size minus 65536
  sectors - see "The disk0 default" below),
  `--origin` (default `*`), `--dnsd`, `--no-trusted-ts`,
  `--no-trusted-backend`, `--no-allow-keysearch`, `--gen-csr`, `--ctx N`
  (default 0), and `--policy LIST` (default `none`, REQ-TOOL-034).
- **Checked before any request** (exit 2, nothing sent): the required
  fields, `--user` / `--email` at most 63 bytes, `--hostname` at most 55
  bytes (a longer name would be cut silently by the device - a wrong TLS
  name), `--origin` at most 127 bytes, the six storage modes, a positive
  disk0 size, the policy names.
- **The disk0 default** (user decision 2026-12-05, second set (c): the
  device's / SDK's own default, no value sent when the SDK allows it):
  the SDK cannot omit the value - `ehem_init_params.storage_disk0size` is
  REQUIRED and refused when not positive before any request
  (`ehem_init_params_init()` leaves it 0), and a PPA requires
  `cfg.storage_disk0size` (an EPA ignores it) - so neither side has a
  default to fall back on. Neither the SDK headers nor its API guide
  document a default value; the one value the SDK itself personalises
  with is `EHEM_DISPOSABLE_DISK0_SECTORS` = 8388608 (its disposable /
  live-test init, "the non-identifying personalisation of the hosted
  development module"), which is also the value hem-tool 1.x sent. The
  default therefore stays 8388608 sectors; the help and the progress line
  say it is a default chosen by the tool because the device needs a
  value. If a later SDK lets the value be omitted, the default becomes
  "not sent".
- **URL:** a wiped device is reached over `http://`; the command is used
  as `hem-tool --url http://<host> init-device ...`.
- **After the init:** a PPA formats its disks in the background and
  answers 409 to everything but status and version until its status
  shows `format` done; init-device polls the status (bounded, ~180 s,
  printing the format progress) before it reboots or prints the next
  steps. With `--reboot` and the format not done in time -> exit 16
  without rebooting; without `--reboot` -> a warning that the device is
  still formatting.
- **Output:** `instanceid`, `reboot_required`, the policy set, the CSR
  when `--gen-csr` was given - converted from the device's base64 DER
  PKCS#10 into PEM (`-----BEGIN CERTIFICATE REQUEST-----`, 64-column
  lines) on stdout or into `--csr-out FILE` -, and the next steps:
  reboot when required (`--reboot` does it and waits), then restore HTTPS
  with `hem-tool --url http://<host> tls-recover` - firmware 1.3.x loads
  its TLS material only from the key storage, which the init has just
  emptied, so the device answers over `http://` only until then - and
  log in. The returned bearer is not printed.
- **Exit codes:** 0 = initialised; 1 = device / login failure, including
  a 406 on the commit ("the device could not store the configuration and
  stays uninitialised - run init-device again"; never a reason to wipe)
  and a 500 on the commit ("it may already be initialised - check
  hem-tool status before retrying"); 2 = usage (the local checks above);
  3 = already initialised - a 409 on the init legs and a status read
  showing the device initialised; 4 = RTC still unset after the check-in
  (403); 5 = configuration rejected by the device (400); common: 15
  (firmware), 16 (any other 409: busy installing or formatting, a
  self-test failure state; or the format not finished before `--reboot`,
  a withheld request - REQ-TOOL-032). `conformance/exit-codes.json`: the
  3 text of `init-device` and `init-wizard` becomes "the device is
  already initialised (409, confirmed by its status)".
- **Auth class:** none - the init endpoints take no bearer; the help says
  the passphrase is input data.

**Rationale:** the SDK can initialise a wiped device and the tool is its
living usage documentation; without this command the only init path is
the Manager's web UI. Rev 5 follows firmware 1.3.x: "already
initialised" moved from 406 to 409 (shared with busy and FLS states,
which the status read tells apart), 406 now means a failed write of an
otherwise valid init, the device needs time to format before it takes a
reboot, the disk size has always been in sectors (the wire value is
unchanged), the CSR comes as base64 DER (the 1.x help called it PEM, so
the tool now produces the PEM it promised), and HTTPS has to be restored
after every initialisation, which makes the `tls-recover` hint correct
again on 1.3.x (rev 3 removed it on firmware 1.2.2 evidence: the 2026-10
wipes kept the TLS material).

**Acceptance criteria:**
- [x] RESOLVED (user decision 2026-10-07, rev 2): master-secret format =
      Manager-compatible BIP39 (24 English words); hex only as the
      scripted escape hatch. The derivation lives in the SDK.
- [ ] OPEN - user decision needed: the next-steps text names
      `tls-recover` again (reverses rev 3 for firmware 1.3.x, see the
      Rationale). Confirm, or keep the rev 3 wording. *(Default taken
      2026-12-05 and implemented: the next step names `hem-tool --url
      http://<host> tls-recover` - workplan/T2-proposal/DECISIONS-TO-CONFIRM.md.)*
- [x] RESOLVED (user decision 2026-12-05, second set (b)):
      `--master-words` / `--master-secret-hex` removed in 2.0.0.
- [x] RESOLVED (user decision 2026-12-05, second set (c)): the
      `--disk0-size` default is the device's / SDK's own if the value can
      be omitted; it cannot (see "The disk0 default"), so 8388608 sectors,
      the SDK's own personalisation value, with the reason recorded.
- [ ] Unit (fake transport; the full sequence and the status replies of
      the SDK's tests/unit/test_init.c `test_init_full` and
      `test_init_409_status_probe`): version -> check-in legs -> GET init ->
      POST init with the Manager-default `cfg`; 409 + a status without
      `inited` -> exit 3; 409 + `"inited":false,"fls_state":4` -> exit 16;
      406 on the commit -> exit 1 with "stays uninitialised"; 500 on the
      commit -> exit 1 with "check hem-tool status"; 403 after the check-in
      -> exit 4; 400 -> exit 5; the master secret appears in no output
      except the one `--master-generate` print.
- [ ] Unit: each local limit (user 64 bytes, email 64, hostname 56,
      origin 128, storage mode 82, disk0 0, policy `foo`) -> exit 2 with
      zero requests.
- [ ] Unit: `EHEM_MASTER_WORDS`, `EHEM_MASTER_SECRET_HEX`, `--master-file`
      with 24 words and with 64 hex digits give the init bodies of the
      equivalent sources (24 words and 64 hex of the same secret ->
      identical bodies); `--master-words w`, `--master-words=w`,
      `--master-secret-hex 00` -> exit 2 with the removal line naming the
      replacement, the value in no output, zero requests; two master
      sources, a `--master-file` of 23 words or 63 hex digits, an
      unreadable file -> exit 2 with zero requests; the secret appears in
      no output.
- [ ] Unit: no `--disk0-size` -> `cfg.storage_disk0size` 8388608 in the
      init body and the progress line naming it the tool's default;
      `--disk0-size 16384` -> 16384.
- [ ] Unit: `EHEM_PASSPHRASE` unset -> the passphrase asked twice on the
      terminal hook; two different answers -> exit 2, zero requests.
- [ ] Unit: `--gen-csr` with a base64 DER `csr` in the reply -> stdout /
      `--csr-out` holds a PEM block whose base64 body decodes to the same
      DER.
- [ ] Unit: after the init, status replies with `format` `status3` then
      `done` -> one progress line, then the next steps; with `--reboot`
      and `format` never `done` within the (test-shortened) bound -> exit
      16 and no reboot request.
- [ ] Unit: the success output names `tls-recover` (subject to the open
      decision above) and the policy set.
- [ ] Live, disposable class (virtual HEM, the live job's init step on
      the module the job created, `--policy` per matrix leg): exit 0; a
      second run -> exit 3; recorded per leg.
- [ ] Attended (REQ-TEST-007, physical device on firmware 1.3.x): date,
      device, instanceid, reboot_required, the format wait observed, then
      `tls-recover` + `status` + a passphrase login; recorded here.
- [ ] `--help` documents every flag with its default, the sectors unit,
      the policy, the irreversibility of the master secret and of the
      policy, why the disk0 default is a tool default, and lists neither
      `--master-words` nor `--master-secret-hex`.
- [ ] `conformance/exit-codes.json` carries the 409 texts of
      `init-device` 3 and `init-wizard` 3; the C copy passes
      `conformance_sync`.
