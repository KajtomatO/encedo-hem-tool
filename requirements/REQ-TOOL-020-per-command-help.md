---
id: REQ-TOOL-020
title: hem-tool per-command help, and a top-level page that folds subcommand families
status: draft
priority: should
revision: 8   # 2026-12-13 rev 8 (review): the folded `keys` / `cipher` summaries in the example page reworded within 80 columns - `device keys` (the protected-key guard is on the rm / update pages), `AES-CBC/GCM, ChaCha20-Poly1305` (the AEAD named, not the bare stream cipher). Rev 7 = 2026-12-13 (user decision on DECISIONS-TO-CONFIRM item 1, "Top help: 45-line cap": "I do not see a need to reduce it so, it can be bigger"): the 45-line cap and its four compaction rules are dropped - `sign` and `verify`, `--cacert FILE` and `--insecure`, `--mobile` and `--timeout SEC` each on their own line, and the closing line becomes a block with one row per common exit code (0, 1, 2, 12 .. 16, the `common` codes of conformance/exit-codes.json, which the conformance gate compares); families stay one line each; every line of the top page fits 80 columns (some summaries shortened). Meaning change, the status stays draft. Rev 6 = 2026-12-05 (second set of user decisions): --passphrase REMOVED in 2.0.0 (decision (b)): no longer a shared option; using it is exit 2 naming EHEM_PASSPHRASE, the hidden prompt (REQ-TOOL-067) and --mobile; the top page drops its line and names the passphrase sources in the options header. The second-set commands (decision (a): verify, ecdh, mac, cipher, attest, keys import) fit the 45-line cap (the rev 5 OPEN question settled: the cap stays 45, the task statement of the decision round) by four rendering rules: `sign|verify` share one line (two top-level commands that are each other's inverse), `--cacert FILE | --insecure` one line (mutually exclusive), `--mobile [--timeout SEC]` one line (--timeout only acts with --mobile), and the two closing lines merged. Meaning change -> draft. Rev 5 = 2026-12-05: hem-tool 2.0 (SDK 2.0.0-rc1) - the top-level page lists a subcommand family as ONE line per auth group (the 2.0 commands would otherwise take the page from 45 to 57 lines), each per-command page lists its own exit codes, the top page's last line names the common codes 12 / 13-14 / 15 / 16; OPEN user decisions: the 45-line cap (or 50) and removing --passphrase in 2.0.0. Meaning change -> draft, section 6.2 impact to run before approval. Rev 4 = 2026-10-27 (STEP-T1-010): moved from encedo-hem-c-api at 1.2.0. Rev 3 = re-verified (STEP-M12-135). Rev 2 = 2026-10-19: --passphrase deprecated
source: user decision 2026-08-06 (M9 scope reshape); rev 7 = user decision 2026-12-13 (workplan/T2-proposal/DECISIONS-TO-CONFIRM.md item 1, answered: no cap needed, the page can be bigger); rev 2 = user decision 2026-10-19 (--passphrase deprecated after the rc1 test); rev 6 = user decision 2026-12-05, second set ((a) the new commands, (b) "REMOVE --passphrase ... refused with exit 2 and a message naming the replacement (EHEM_PASSPHRASE or the prompt ...)", the 45-line page); user decision 2026-12-05 (hem-tool 2.0, scope "Everything bound": hpke, xwing, kdf, otp, defrag, config); design critique 2026-12-05 section 6 (the 45-line budget, the folded page drafted at exactly 45 lines); c/tests/unit/check_conformance_sync.cmake (rev 7: compares the top page's exit-code rows with the JSON's `common` codes); moved from encedo-hem-c-api (requirements/REQ-TOOL-020-per-command-help.md at v1.2.0) by user decision 2026-10-27
depends_on: ["REQ-TOOL-019", "REQ-TOOL-067"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#3-the-cli", "ARCHITECTURE.md#7-milestones"]
---

# hem-tool per-command help, and a top-level page that folds subcommand families

hem-tool SHALL provide per-command help - `hem-tool <command> --help` and
`hem-tool help <command>` - showing that command's synopsis, description,
auth requirement, only the options that apply to it, and its own exit
codes.

- **Per-command page:** synopsis (positional arguments spelled out), one
  description paragraph, the auth requirement, *only* that command's
  options, its own exit codes (the per-command codes of
  `conformance/exit-codes.json`) with a pointer to the common ones, and a
  pointer to the shared connection/auth options (`--url`, `--cacert`,
  `--insecure`, `--mobile`, `--timeout`) and to the passphrase sources
  (`EHEM_PASSPHRASE`, else the hidden prompt of REQ-TOOL-067).
- **`--passphrase` is removed** (rev 6, user decision 2026-12-05; it was
  deprecated since rev 2, 1.2.0): it is no longer a shared option and no
  page renders it. Given in any position or spelling (`--passphrase PW`,
  `--passphrase=PW`), on any command, it is a usage error - exit 2,
  nothing sent, the value never echoed - with one stderr line naming the
  replacements: `error: --passphrase was removed in hem-tool 2.0.0 - set
  EHEM_PASSPHRASE or let hem-tool ask (hidden prompt), or use --mobile`
  (REQ-TOOL-039 lists it among the removed options; the refusal comes
  before `--help` / `--version` are acted on).
- **Top-level page** (`hem-tool --help`, bare `hem-tool`, `hem-tool
  help`): the shared connection/auth options, each on its own line, and
  the passphrase sources (`EHEM_PASSPHRASE`, else the hidden prompt of
  REQ-TOOL-067); then the REQ-TOOL-019 auth-grouped listing with **one
  line per command, or per subcommand family within an auth group** - the
  family name in the name column and its subcommands at the start of the
  summary (`keys  list|pub|gen|import|rm|update - ...`); a family member
  in another group keeps its own line there (`keys types`, `ext pair`).
  Every top-level command has its own line (`sign` and `verify` too). The
  page closes with the common exit codes, one row each with a few words
  (0, 1, 2, 12, 13, 14, 15, 16 - the `common` codes of
  `conformance/exit-codes.json`; 13 and 14 name `--mobile`), under a
  header pointing at `hem-tool help <command>` for a command's own codes.
  No per-command option appears. There is no line cap (rev 7); every line
  of the page fits **80 columns**.
- **Families resolve at both depths:** `help keys` / `help cipher` lists
  the family's subcommands with their one-line summaries; `help keys rm`
  (or `keys rm --help`) is the command page. Each family has a one-line
  family summary in the registry.
- `hem-tool help <unknown>` is an error naming it, exit 2.
- Synopses, descriptions, auth classes, option lists, exit codes and
  family summaries come from the shared command registry - main.c only
  renders.

**The top page (rev 7, 57 lines at hem-tool 2.0.0):**
```
hem-tool 2.0.0 - Encedo HEM device CLI
usage: hem-tool [options] <command> [command options]
       hem-tool help <command>   (or: <command> --help)   |   hem-tool --version

connection/auth options (every command):
  --url URL          device base URL (or EHEM_URL; default https://my.ence.do)
  --cacert FILE      verify TLS against this CA/pinned certificate
  --insecure         skip TLS verification (lab use only)
  --mobile           one push per command on the paired phone, no passphrase
  --timeout SEC      with --mobile: wait SEC for the answer (default 60)
  (passphrase: EHEM_PASSPHRASE, else a hidden prompt on the terminal)

commands needing NO credentials:
  status           device status and version
  checkin          check-in handshake (refreshes device TLS cert + clock)
  init-device      personalise an UNINITIALISED device (attended; http:// URL)
  init-wizard      initialise a device step by step, every setting explained
  keys types       explain the key types the device creates (local, no device)

commands needing a bearer - passphrase or --mobile:
  keys             list|pub|gen|import|rm|update - device keys
  sign             sign a message with a device key (ECDSA, EdDSA, ML-DSA)
  verify           check a signature with a device key (ECDSA, EdDSA, ML-DSA)
  random           read N bytes (1..8192) of the device's random generator
  ecdh             ECDH with a device key: raw secret, its hash, or HKDF output
  mac              gen|verify - HMAC with a device key (stored, or ECDH-derived)
  cipher           encrypt|decrypt|wrap|unwrap - AES-CBC/GCM, ChaCha20-Poly1305
  hpke             seal|open - HPKE (RFC 9180): seal to a key, open in the HEM
  xwing            pub|encaps|decaps - X-Wing KEM on an MLKEM768 + X25519 pair
  kdf              derive key material from a device HMAC key (HKDF, SP 800-108)
  otp              code|verify|derive - HOTP/TOTP with a device SHA1 seed
  attest           show|token - attestation material and tokens (UNVERIFIED)
  logs             list|get|key - audit-log files and the log-signing key
  ext              list|login - paired authenticators; push-confirm login demo
  config           print the device configuration and policy (read-only)
  selftest         run the device self-test battery
  defrag           check|start - key-storage reclaim report/run (start REBOOTS)
  reboot           reboot the device (DISRUPTIVE)

commands needing a PASSPHRASE (the device demands sub="U"):
  ext pair         pair the Encedo mobile app (terminal QR)
  wipe-device      WIPE the device (IRREVERSIBLE; typed-hostname confirmation)
  recovery         diagnose TLS/certificate trouble and run the matching fix

manual recovery (building blocks of `recovery`; passphrase):
  cert-install     harvest + install the cloud TLS certificate (REBOOTS)
  tls-recover      restore HTTPS after an initialisation (DISRUPTIVE)

exit codes (every command; its own codes: hem-tool help <command>):
  0   success
  1   failure - the message says which (device, cloud or login error)
  2   usage error - refused before anything was sent
  12  the SDK's crypto library is missing or not the one it was built for
  13  --mobile: the push was not answered in time
  14  --mobile: the push was rejected on the phone
  15  device firmware not supported (below 1.3.0: use hem-tool 1.3.0)
  16  the device's state forbids it (busy, not initialised, ...) - see status
```

**Rationale:** the flat options list stopped scaling milestones ago, and
the tool doubles as the SDK's living documentation - help quality is
documentation quality (user decision 2026-08-06). The second-set commands
add listing lines (`verify`, `ecdh`, `mac`, `cipher`, `attest`; `keys
import` folds into `keys`, wrap / unwrap into `cipher`); rev 6 squeezed
them into 45 lines with four compaction rules, which the user dropped
(2026-12-13: "it can be bigger") - one option or command per line and the
common exit codes spelled out read more easily than a page held to a line
count; the 80-column limit keeps every line readable in a default
terminal. The "manual recovery" section (user decision 2026-10-07)
stays. `--passphrase` goes because a passphrase on the command line stays
in the shell history and shows in the process list; a major release may
break scripts, and the message names the two replacements. Listing each
command's own exit codes on its page is what scripts need now that
several commands give code 3 a different meaning (`selftest`,
`wipe-device`, `logs key`, `hpke open`, `otp verify`, `defrag check`,
`verify`, `ecdh`, `mac verify`, `cipher decrypt`, `cipher unwrap`).

**Acceptance criteria:**
- [x] RESOLVED (user decision 2026-12-05, second set): remove
      `--passphrase` in 2.0.0 (rev 5 OPEN). The 45-line cap settled then
      was dropped by the user 2026-12-13 (DECISIONS item 1: "it can be
      bigger", rev 7).
- [ ] Unit (test_registry `test_top_page_shape`,
      `test_top_page_lists_everything`): every line of the top page is at
      most 80 columns and ASCII; it contains one `keys`, `hpke`, `xwing`,
      `otp`, `logs`, `ext`, `defrag`, `mac`, `cipher`, `attest` line, and
      `sign` and `verify` each on their own line in the bearer group, every
      top-level command and every family listed; no `keys list` / `hpke
      seal` / `cipher wrap` line; `keys types` under none and `ext pair`
      under passphrase-only; `--cacert FILE`, `--insecure`, `--mobile` and
      `--timeout SEC` each on their own line (no `sign|verify`, `--cacert
      FILE | --insecure` or `--mobile [--timeout SEC]` fold); the closing
      block has one row per common exit code; no `--passphrase` anywhere;
      no command-specific option (`--sigctx`, `--wait`, `--peer-pub`,
      `--hkdf-ctx`) appears.
- [ ] Conformance gate: the top page's exit-code rows are exactly the
      `common` codes of `conformance/exit-codes.json`, rows 13 and 14
      naming `--mobile`.
- [ ] Unit (`test_registry_complete`): every registered command and every
      family has a non-empty synopsis / summary / details, and each family
      a family summary; both help spellings render for every command,
      `help sign` and `help verify` separately.
- [ ] Unit: each per-command page lists exactly the per-command codes of
      `conformance/exit-codes.json` for that command (`help verify` shows
      3, `help ecdh` 3, `help cipher decrypt` 3, `help kdf` none) and
      points at the common codes (the conformance gate compares the
      registry with the JSON).
- [ ] Unit: `help cipher` lists `encrypt`, `decrypt`, `wrap`, `unwrap`;
      `help nosuch` -> exit 2 naming it.
- [ ] CLI (`tool_startup_cli`, the real binary): `--passphrase x keys
      types`, `--passphrase=x keys types` and `keys list --passphrase x
      --help` -> exit 2, one `error:` line naming `EHEM_PASSPHRASE`, the
      prompt and `--mobile`, `x` not in the output (replaces the rev 2
      deprecation-warning criterion).
- [x] (rev 1-4 record) test_registry `test_per_command_help`,
      `test_top_page_shape` (45 lines at 1.3.0), `tool_startup_cli` (the
      one `warning:` line of `--passphrase`), green on every CI leg of
      1.2.0 / 1.3.0; re-run on SDK 2.0 is part of the rev 5 / 6 rework.
