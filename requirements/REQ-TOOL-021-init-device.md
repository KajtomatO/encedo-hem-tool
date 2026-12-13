---
id: REQ-TOOL-021
title: hem-tool init-device - personalise an uninitialised device
status: draft
priority: should
revision: 8   # 2026-12-13: the OPEN criterion decided - the user accepted the default of workplan/T2-proposal/DECISIONS-TO-CONFIRM.md item 33 ("Rest is accepted."): the next steps name `hem-tool --url http://<host> tls-recover`; the criterion is ticked on the unit tests that show it, and the success-output criterion no longer waits on a decision; no behaviour change. Rev 7 = 2026-12-05 (user decision "Refer default in encedo-manager", answering "what should the disk0 default be"): the --disk0-size default is Encedo Manager's rule (encedo-manager 05cf964 app/views/personalise.js start(), app/session.js) - a quarter of the card the device status reports, in whole GiB, clamped to 1 .. card - 1 GiB; with the card size unknown or under 2 GiB, hem-tool's own fallback 8388608 sectors (the 1.x value; the Manager's form sends 1 GiB there - corrected the same day after review, the text first called 8388608 the Manager's fallback); without --disk0-size one status read before the check-in; the progress line names where the value came from. Replaces rev 6 (c)'s fixed 8388608. Meaning change -> draft. Rev 6 = 2026-12-05 (second set of user decisions): (b) --master-words and --master-secret-hex REMOVED (were DEPRECATED in rev 5): each is exit 2 naming EHEM_MASTER_WORDS / EHEM_MASTER_SECRET_HEX or --master-file; the passphrase from EHEM_PASSPHRASE or the hidden prompt, asked twice here (REQ-TOOL-067; --passphrase removed, REQ-TOOL-020 rev 6); (c) --disk0-size default = the device's / SDK's own default if the SDK can omit the value - it cannot (ehem_init_params.storage_disk0size REQUIRED > 0, and a PPA requires the cfg field), so the default stays 8388608 sectors, the one value the SDK itself personalises with, and the reason is recorded here; the two rev 5 OPEN criteria resolved. Meaning change -> draft. Rev 5 = 2026-12-05: hem-tool 2.0 (SDK 2.0.0-rc1, firmware 1.3.x) - outcomes re-mapped (already initialised = 409 + status read -> 3, other 409 -> 16, 406 = write failed -> 1 "retry"), local limits checked before traffic, --policy (REQ-TOOL-034), --disk0-size in sectors, the CSR written as PEM from the device's base64 DER, the wait for the post-init disk format, and the next steps naming tls-recover (firmware 1.3.x is HTTP-only after an init - this reverses the rev 3 hint removal and needs the user's confirmation); critique pass the same day: the master secret leaves the command line (--master-words / --master-secret-hex DEPRECATED, --master-file and EHEM_MASTER_SECRET_HEX added), the exit-codes.json 3 text owned here. Meaning change -> draft. Rev 4 = 2026-10-27 (STEP-T1-010): moved from encedo-hem-c-api at 1.2.0, text unchanged. Rev 3 = 2026-10-10: user decision "remove any hints about recovery"
source: user decision 2026-12-05 "Refer default in encedo-manager" (the disk0 default); Encedo Manager (encedo-manager 05cf964) app/views/personalise.js start() (disks = parseStorage(status); totalGb = sectorsToGb(sum of the disks' sectors); disk0Gb = Math.max(1, Math.min(totalGb - 1, Math.round(totalGb / 4) || 1)); "How the card is shared between the regular disk and the secure drive. A quarter for the regular disk suits most people.") and app/session.js (SECTORS_PER_GB 2097152; sectorsToGb floor; gbToSectors round(gb) * 2097152; parseStorage "<sectors>:<state>"; initialise: storage_disk0size ?? 8388608); encedo-hem-c-api 2.0.0-rc1 include/ehem/system.h ehem_status_info.storage (PPA only, one "<last sector>:rw|ro|-" per disk, "0:-" before the card is mapped); user decision 2026-10-07 (M10: "add both init-device and wipe-device to the tool"; attended-only); user decision 2026-12-05, second set ((b) remove --master-words / --master-secret-hex / --passphrase, exit 2 naming the replacement; (c) "--disk0-size: default = the device's / SDK's own default - send no value when not given if the SDK allows omitting it ...; if the SDK cannot omit it, use the SDK-documented default and record why"); encedo-hem-c-api 2.0.0-rc1 tests/disposable/disposable_init.h EHEM_DISPOSABLE_DISK0_SECTORS 8388608 ("the non-identifying personalisation of the hosted development module"), src/proto_auth.c (storage_disk0size <= 0 refused before any I/O), tests/unit/test_init.c (0 and -1 refused), docs/FW-1.3.1-DIFFERENCES.md (the hosted module personalised with disk0 8388608 sectors); user decision 2026-12-05 (hem-tool 2.0 on firmware 1.3.x; "Everything bound" incl. --policy; exit 16); encedo-hem-c-api 2.0.0-rc1 include/ehem/auth.h ehem_device_init / ehem_init_params (local refusals: user / email > 63, hostname > 55, origin > 127 bytes, storage_mode outside {80,81,83,160,161,163}, disk0 <= 0, an unknown policy bit; `storage_disk0size` in SECTORS; `csr` base64 DER PKCS#10; "a PPA formats its disks in the background: until that ends every endpoint except ehem_system_status() and ehem_system_version() answers 409"), docs/API-GUIDE.md row ehem_device_init (409 + one status probe naming the cause; 406 "writing the configuration failed; the device stays uninitialised - retry with a new challenge"; 500 "the device may already be initialised - check ehem_system_status before retrying"; 400 -> ARG "cfg rejected"; 403 -> DEVICE "device RTC not set") and "Firmware compatibility" (after an init a PPA loads HTTPS only from the key storage: HTTP-only until ehem_tls_recover and a reboot); Encedo Manager assets/build.js initFinal (the client flow); rev 3: user decision 2026-10-10; moved from encedo-hem-c-api by user decision 2026-10-27
depends_on: ["REQ-AUTH-011", "REQ-AUTH-012", "REQ-SYS-003", "REQ-TEST-007", "REQ-TOOL-031", "REQ-TOOL-032", "REQ-TOOL-037", "REQ-TOOL-039", "REQ-TOOL-067"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#3-the-cli", "ARCHITECTURE.md#7-milestones"]
---

# hem-tool init-device - personalise an uninitialised device

`hem-tool init-device` SHALL initialise an uninitialised device: it
checks the inputs locally, checks the firmware (REQ-TOOL-031), reads
the status for the disk0 default when no size is given, runs a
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
  `--disk0-size N` in **sectors** of 512 bytes (default: Encedo
  Manager's, a quarter of the card in whole GiB; hem-tool's fallback
  8388608 = 4 GiB when the card size is unknown or under 2 GiB - see "The
  disk0 default" below; above the card's
  size the device takes the card size minus 65536 sectors),
  `--origin` (default `*`), `--dnsd`, `--no-trusted-ts`,
  `--no-trusted-backend`, `--no-allow-keysearch`, `--gen-csr`, `--ctx N`
  (default 0), and `--policy LIST` (default `none`, REQ-TOOL-034).
- **Checked before any request** (exit 2, nothing sent): the required
  fields, `--user` / `--email` at most 63 bytes, `--hostname` at most 55
  bytes (a longer name would be cut silently by the device - a wrong TLS
  name), `--origin` at most 127 bytes, the six storage modes, a positive
  disk0 size, the policy names.
- **The disk0 default** (user decision 2026-12-05, "Refer default in
  encedo-manager"; it replaces rev 6's fixed 8388608): without
  `--disk0-size`, init-device reads the device status once, before the
  check-in, and computes Encedo Manager's default from its storage
  entries (`ehem_status_info.storage`, PPA only: one `<last
  sector>:<state>` per disk):
  - total = the sum over the entries of (last sector + 1); an entry that
    is not `<digits>:...` makes the total unusable;
  - card GiB = floor(total / 2097152);
  - card GiB >= 2: disk0 = clamp(round(card GiB / 4), 1, card GiB - 1)
    GiB x 2097152 sectors (Encedo Manager's `Math.round`, x.5 rounds
    up) - e.g. 64 GiB -> 16 GiB = 33554432 sectors, 7 GiB -> 2 GiB, 3 GiB
    -> 1 GiB;
  - otherwise - no entries (an EPA, which ignores the field), `0:-`
    (the card not mapped yet after power-up),
    an unusable entry, a card under 2 GiB, an unreadable status -:
    hem-tool's fallback 8388608 sectors (4 GiB), the value hem-tool 1.x
    sent. This is not what the Manager's form sends here: its rule gives
    1 GiB (`Math.max(1, ...)` with a total of 0 or 1 GiB), and
    personalise.js always passes that value, so app/session.js's
    `storage_disk0size ?? 8388608` applies only to a caller that chose no
    split, never to the form. hem-tool keeps 4 GiB and names it its own
    (user decision 2026-12-05, asked "4 GiB or the Manager's 1 GiB":
    "4 GiB (current)").
  The value is always sent: the SDK cannot omit it
  (`ehem_init_params.storage_disk0size` is REQUIRED and refused when not
  positive) and a PPA requires `cfg.storage_disk0size`. The progress line
  says where the value came from: `disk0 N sectors (a quarter of the X
  GiB card, Encedo Manager's default)` or `disk0 8388608 sectors (4 GiB,
  hem-tool's fallback: card size unknown or under 2 GiB)`; a given
  `--disk0-size` is printed plain and costs no status read. (The
  hem-playground virtual HEM of the CI `live` job reports a 14 GiB card
  before the init, so it gets round(3.5) = 4 GiB = 8388608 sectors, the
  1.x value - seen 2026-12-05 with `./dev playground up`.)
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
- [x] DECIDED (user, 2026-12-13 - DECISIONS-TO-CONFIRM item 33
      accepted): the next steps name `hem-tool --url http://<host>
      tls-recover` again (this reverses rev 3 for firmware 1.3.x, see the
      Rationale). Shown by test_init_tool.c `test_full_defaults` (the
      success output names `tls-recover`) and test_wizard.c
      `test_defaults_match_init_device` (the wizard's closing text).
      *(Was OPEN in rev 5-7, the default taken 2026-12-05.)*
- [x] RESOLVED (user decision 2026-12-05, second set (b)):
      `--master-words` / `--master-secret-hex` removed in 2.0.0.
- [x] RESOLVED (user decision 2026-12-05, "Refer default in
      encedo-manager"; it replaces the rev 6 outcome of the second set
      (c), a fixed 8388608): the `--disk0-size` default is Encedo
      Manager's rule, see "The disk0 default".
- [ ] Unit (fake transport; the full sequence and the status replies of
      the SDK's tests/unit/test_init.c `test_init_full` and
      `test_init_409_status_probe`): version -> status (no
      `--disk0-size`) -> check-in legs -> GET init -> POST init with the
      Manager-default `cfg`; 409 + a status without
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
- [ ] Unit (the rule, no device): no status, no storage entries, `0:-`,
      a card under 2 GiB, an entry of another form -> 8388608; one entry
      `134217727:rw` (64 GiB) -> 33554432; the two entries `125829120:-`,
      `16777216:-` (68 GiB) -> 17 GiB; 2 GiB -> 1 GiB; 3 GiB -> 1 GiB; 7
      GiB -> 2 GiB; never above card - 1 GiB.
- [ ] Unit (fake transport): no `--disk0-size` -> one status read before
      the check-in; a 64 GiB card -> `cfg.storage_disk0size` 33554432 and
      the progress line naming the quarter of the card; a status without
      storage entries or an unreadable one -> 8388608 and the line naming
      hem-tool's fallback; `--disk0-size 16384` -> 16384, a plain line,
      no status read.
- [ ] Unit: `EHEM_PASSPHRASE` unset -> the passphrase asked twice on the
      terminal hook; two different answers -> exit 2, zero requests.
- [ ] Unit: `--gen-csr` with a base64 DER `csr` in the reply -> stdout /
      `--csr-out` holds a PEM block whose base64 body decodes to the same
      DER.
- [ ] Unit: after the init, status replies with `format` `status3` then
      `done` -> one progress line, then the next steps; with `--reboot`
      and `format` never `done` within the (test-shortened) bound -> exit
      16 and no reboot request.
- [ ] Unit: the success output names `tls-recover` (decided above) and
      the policy set.
- [ ] Live, disposable class (virtual HEM, the live job's init step on
      the module the job created, `--policy` per matrix leg): exit 0; a
      second run -> exit 3; recorded per leg.
- [ ] Attended (REQ-TEST-007, physical device on firmware 1.3.x): date,
      device, instanceid, reboot_required, the format wait observed, then
      `tls-recover` + `status` + a passphrase login; recorded here.
- [ ] `--help` documents every flag with its default, the sectors unit,
      the policy, the irreversibility of the master secret and of the
      policy, the disk0 default rule (a quarter of the card; hem-tool's
      fallback 8388608 when the card size is unknown or under 2 GiB), and
      lists neither
      `--master-words` nor `--master-secret-hex`.
- [ ] `conformance/exit-codes.json` carries the 409 texts of
      `init-device` 3 and `init-wizard` 3; the C copy passes
      `conformance_sync`.
