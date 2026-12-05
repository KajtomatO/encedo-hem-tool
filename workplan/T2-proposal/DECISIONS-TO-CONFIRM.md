# T2 (hem-tool 2.0.0) - defaults Claude took, for the user to confirm

Status: PROPOSAL, 2026-12-05. Nothing here is approved. Every item is a
default Claude took where a design question was open (the drafts' notes,
the critique, the implementation's deviations). The working tree
implements every default as written here. Confirming an item = the
default stays. Choosing the alternative = rework in the step named.

Sources: design notes (notes-core, notes-crypto, notes-otpsys,
notes-revisions, notes-round3), critique.md section 10, impl-notes.md
("Deviations" of every stage), port-notes.md "Policy choices made", and
live-notes / live2 / live3. Those are session scratch files outside the
repository. The "where" column names repository files.

## The user's decisions of 2026-12-05 (recorded, not re-asked)

- (1) "hem-tool 2.0.0; tags c-v2.0.0-rcN on the SDK's 2.0.0-rcN, an rc may be
  proven on the virtual HEM (hem-playground) only; the final c-v2.0.0 only
  after the SDK's final v2.0.0 is pinned AND an attended run on a physical
  firmware 1.3.x device; hem-tool 1.3.0 stays the release for firmware
  1.2.2 devices, no maintenance branch."
- (2) "a CI 'live' job mirroring the SDK's (dispatch + c-v* tags, policy legs
  none / all three, integration then disposable on a module the job
  created; cert-install's live test to a 'physical' label never in CI)."
- (3) "exit 15 = firmware below 1.3.0 or unreadable; exit 16 = device busy /
  state (with the init-3 and ext-pair-4 exceptions); a device 400 keeps
  exit 1."
- (4) "scope 'everything bound': the 2.0 features of existing commands + new
  commands hpke, xwing, kdf, otp, defrag, config, and (second set) ecdh,
  verify, mac, cipher (incl. wrap/unwrap), attest, keys import."
- (5) "--passphrase, --master-words, --master-secret-hex REMOVED in 2.0.0
  (exit 2 naming the replacement; hidden passphrase prompt
  REQ-TOOL-067)."
- (6) "--disk0-size: the device/SDK default was asked for." **Outcome, for
  the user to confirm:** the SDK requires the value
  (`ehem_init_params.storage_disk0size` "REQUIRED (> 0)", refused before
  any I/O) and documents no default, and a PPA requires the cfg field.
  hem-tool therefore keeps sending 8388608 sectors (4 GiB, the SDK's own
  `EHEM_DISPOSABLE_DISK0_SECTORS`). The progress line says
  `disk0 8388608 sectors (hem-tool's default - the device needs a value)`.
  Where: c/src/init_cmd.c, c/src/wizard.c, c/src/registry.c
  (`--disk0-size` row); REQ-TOOL-021 rev 6 "The disk0 default".
  Alternative: a smaller default (e.g. 16384 = 8 MiB), or a required
  option.

## Defaults to confirm

Each item gives the question, the default taken, the alternative, and
where it lives.

### A. Help and command shape

1. **Top help: 45-line cap.**
   - Default: the cap stays 45. A family is folded to one line per auth
     group. Four compactions apply: `sign|verify` on one line,
     `--cacert FILE | --insecure`, `--mobile [--timeout SEC]`, and one
     closing exit-code line. The page is exactly 45 lines.
   - Alternative: raise the cap to 50, or drop the "manual recovery"
     header and keep `--cacert` / `--insecure` apart.
   - Where: c/src/registry.c (FAMILIES, TOP_OPTIONS, SHARED_LINES, the
     top-page renderer); test_registry.c `test_top_page_shape`,
     `test_top_page_lists_everything`. REQ-TOOL-020 rev 6.
2. **Exit codes on the per-command pages.**
   - Default: each page lists its own exit codes, then a two-line common
     block (0/1/2/12/13-14/15/16).
   - Alternative: the codes only in conformance/exit-codes.json and on
     the top page.
   - Where: registry.c (EX_* rows); check_conformance_sync.cmake compares
     them with the JSON.
3. **Family names.**
   - Default: `xwing pub|encaps|decaps` (not `kem`); `cipher
     encrypt|decrypt|wrap|unwrap` (wrap/unwrap inside cipher, not
     top-level); `mac gen|verify`; `attest show|token`; `otp
     code|verify|derive`; `defrag check|start`.
   - Alternative: `kem` folding in ML-KEM; top-level `wrap` / `unwrap`.
     The page is full at 45, so that would need one more compaction.
   - Where: registry.c FAMILIES; main.c dispatch.
4. **Second-key option names.**
   - Default: `--x25519-kid KID2` for the X25519 half of X-Wing.
     `--peer-kid` / `--peer-pub FILE` for ECDH peers (ecdh, mac, cipher,
     otp derive).
   - Alternative: the SDK's `ext_kid` as `--ext-kid`.
   - Where: main.c option table; registry.c option rows.
5. **Unknown or inapplicable options.**
   - Default: exit 2, driven by the registry, before anything is sent.
     The error is "--X is not an option of '<cmd>' - see hem-tool help
     <cmd>".
     - `random --kid` gets the removal text.
     - init-wizard given an init-device flag points at init-device.
     - More than 64 distinct option names is exit 2.
     - `random --hex` is now refused as well.
   - Alternative: warn and ignore.
   - Where: main.c `note_option`; registry.c `hem_registry_check_options`,
     REMOVED_OPTIONS. REQ-TOOL-039.

### B. Exit codes and outcomes

6. **sign: the default ECDSA output.**
   - Default: DER (the 1.x bytes); `--p1363` gives raw `r || s`.
   - Alternative: raw by default (what SDK 2.0 returns), with `--der`.
     That would change the output in a major release.
   - Where: c/src/sign.c `hem_sign_run`, `hem_sign_ecdsa_raw_to_der`.
     REQ-TOOL-008 rev 3, OPEN criterion.
7. **New per-command verdict codes.** The cryptographic "no" is exit 3:
   - `hpke open` 3 (did not open);
   - `cipher decrypt` 3 and `cipher unwrap` 3;
   - `verify` 3, `mac verify` 3;
   - `ecdh` 3 (raw secret refused by the policy);
   - `otp verify` 3 / 4 (no match / replay);
   - `logs key` 3 (invalid proof);
   - `defrag check` 3 (storage fault);
   - `defrag start` 3 / 4 / 5 (declined / timeout / service lock).
   - Alternative: exit 1 with a message.
   - Where: the `*_cmd.h` exit enums; conformance/exit-codes.json.
8. **status on a FAULT.**
   - Default: `status` exits 0 when it reports a FAULT. Only firmware
     below 1.3.0 gives 15, and the report is printed first.
   - Alternative: a distinct code for a FAULT.
   - Where: c/src/status_cmd.c `hem_status_run`. REQ-TOOL-053.
9. **Withheld requests.**
   - Default: exit 16 ("withheld" per REQ-TOOL-032) when a wait ends
     because the device's own status says it would refuse the request.
     This covers the tls-recover format wait, the init-device `--reboot`
     format wait, and defrag start with invalid records.
   - Alternative: exit 1 ("a wait ran out").
   - Where: c/src/recover.c, init_cmd.c, defrag_cmd.c via
     `hem_tool_state_refusal`.
10. **keys gen 409.**
    - Default: a 409 always prints the storage-full line as well as the
      16 text. The SDK cannot tell storage-full from busy.
    - Alternative: the generic 16 text only.
    - Where: c/src/keys.c (gen).
11. **keys import 409.**
    - Default: the same-key hint (the KID is the SHA-1 of the public key)
      plus the generic 16 text. The two lines are redundant but accurate.
    - Alternative: the specific hint only.
    - Where: c/src/keys_import.c.
12. **verify edge cases.**
    - Default:
      - a non-ML-DSA signature longer than `EHEM_VERIFY_SIG_MAX` (148) is
        exit 3 with no request;
      - an ECDSA `--alg` with a DER signature on a non-ECDSA key is exit 1
        after the key read;
      - a DER INTEGER 0 is refused (exit 2).
    - Alternative: exit 2 for the oversize signature (what the SDK would
      return).
    - Where: c/src/verify_cmd.c, sign.c `hem_sign_ecdsa_der_to_raw`.
13. **A failed secret-file write.**
    - Default: a write that fails after the device answered is exit 1,
      not 2.
    - Where: hpke_cmd.c, kdf_cmd.c, xwing_cmd.c, ecdh_cmd.c, cipher_cmd.c.

### C. Credentials and the prompt (REQ-TOOL-067)

14. **Who gets the prompt.**
    - Default: every command that logs in can ask, not only init-wizard.
      - It asks on the terminal (/dev/tty, CONIN$/CONOUT$), never stdin,
        with echo off.
      - It asks once per run, after the local checks and before the
        firmware check. init-device asks twice.
      - It is off unless main() enables it, so library and unit callers
        keep the old refusal.
    - Alternative: only init-wizard's prompt; no prompt elsewhere
      (EHEM_PASSPHRASE or --mobile only).
    - Where: c/src/tool_auth.c `hem_tool_ask_passphrase`,
      `hem_tool_firmware_gate`, `hem_tool_login`; main.c
      `hem_tool_prompt_enable`; prompt.c.
15. **When it asks.**
    - Default: up front everywhere, also where the run may not need it:
      - recovery's healthy path;
      - `attest token` without a KID;
      - `reboot`, before its first request.
    - The one exception is cert-install. It asks only when an install is
      needed, after the check-in, so a credential-less "already current"
      stays exit 0. Its no-passphrase exit 2 comes after requests (a new
      "2" row for cert-install in exit-codes.json).
    - Alternative: lazy everywhere, or up front everywhere including
      cert-install.
    - Where: cert_install.c, recovery.c, attest_cmd.c, main.c
      (cmd_reboot).
16. **Prompt edge cases.**
    - Default:
      - an empty EHEM_PASSPHRASE counts as unset, so the tool asks;
      - `hem_tool_login` refuses "" instead of sending it;
      - the answer limit is 256 bytes;
      - the four error texts ("no terminal to ask on" and the rest) are
        Claude's wording.
    - Where: tool_auth.c.
17. **init-device: when it asks.**
    - Default: after the `--master-file` / environment parse. For
      `--master-generate` it asks before the mnemonic is generated.
    - Alternative: at the top of step 1.
    - Where: c/src/init_cmd.c `init_passphrase`.
18. **`--master-file` content.**
    - Default: exactly 64 hex digits is a hex secret; anything else is
      parsed as BIP39 words.
    - Alternative: an explicit form marker.
    - Where: init_cmd.c `read_master_file`.

### D. Inputs and outputs

19. **Secret outputs.**
    - Default: the secret outputs refuse an existing path. These are
      `hpke open --out`, `xwing encaps --ss-out`, `xwing decaps --out`,
      `kdf --out`, `ecdh --out`, `cipher decrypt --out` and `cipher
      unwrap --out`.
      - The file is created new (O_EXCL, mode 0600); a dangling symlink
        is refused; the check runs before any request.
      - Non-secret outputs overwrite.
      - On Windows the file takes its folder's ACL.
    - Alternative: overwrite, then chmod 0600.
    - Where: c/src/secret_out.c `hem_secret_path_check`,
      `hem_secret_write_file`; cmd_io.c `hem_io_out_check`. REQ-TOOL-038.
20. **A secret on the terminal.**
    - Default: secret bytes may go to a terminal, after a one-line
      warning on stderr. Piped output gets no warning.
    - Alternative: refuse a terminal without `--out`.
    - Where: secret_out.c `hem_secret_write_stdout`,
      `hem_secret_write_labeled`.
21. **Default encodings.**
    - Default: padded base64 for kdf, xwing, ecdh, mac gen, cipher wrap /
      unwrap and sign; `--hex` / `--raw` on request. random stays hex.
    - Alternative: hex everywhere.
    - Where: the `*_cmd.c` printers.
22. **BYTES values.**
    - Default: the `hex:` / `b64:` / `file:` / `text:` prefix is
      mandatory; an unprefixed value is exit 2.
      - Empty, or decoding to zero bytes, means absent.
      - b64 accepts non-canonical pad bits.
      - `file:` with an empty path is refused.
    - Alternative: accept unprefixed text.
    - Where: c/src/bytes_arg.c `hem_bytes_arg`;
      conformance/byte-values.json. REQ-TOOL-040.
23. **BYTES scope.**
    - Default: only the new 2.0 options take BYTES. `--sigctx` stays
      literal text and `logs key --challenge` stays plain hex.
    - Alternative: migrate them too (a breaking change).
    - Where: sign.c, logs.c.
24. **Envelopes.**
    - Default: line-format ASCII text, not JSON, with info / aad not
      inside. The format names are `hem-tool-hpke-v1` and
      `hem-tool-cipher-v1`.
    - Reader limits the drafts left open:
      - kdf / aead names of 1..23 visible ASCII characters;
      - no stray CR;
      - blank lines only at the end;
      - input of at most 8192 bytes.
    - The vectors are read at run time by the tests, not copied into a
      gate.
    - Where: c/src/hpke_cmd.c, cipher_cmd.c;
      conformance/hpke-envelope.json, cipher-envelope.json. REQ-TOOL-043
      and REQ-TOOL-061.
25. **`mac gen` output.**
    - Default: no `--out` option (a MAC is not secret; redirect stdout,
      as with sign).
    - Alternative: add `--out` for symmetry.
    - Where: mac_cmd.c, registry.c.
26. **`ecdh --hkdf`.**
    - Default: one HKDF item per run. The SDK and the firmware batch up
      to 8.
    - Alternative: a repeatable `--info`.
    - Where: c/src/ecdh_cmd.c.
27. **`attest token` nonce.**
    - Default: without `--nonce`, the tool draws 32 host-random bytes and
      prints them last (`nonce: <hex>`).
    - Alternative: make `--nonce` required.
    - Where: c/src/attest_cmd.c `hem_attest_token_run`; osrand.c.
28. **attest verification.**
    - Default: both attest commands print a stderr "note: UNVERIFIED
      ..."; the tool does no local verification (the SDK offers none).
    - Alternative: wait for SDK verification helpers.
    - Where: attest_cmd.c `unverified_note`.

### E. Transport and safety

29. **http:// refused.**
    - Default: an `http://` URL is exit 2 before connecting for the key
      and crypto commands:
      - keys list / pub / gen / import / rm / update, sign, verify,
        random;
      - ext list, hpke, xwing, kdf, otp, ecdh, mac, cipher;
      - attest token with a KID.
    - `config`, `defrag check` and `attest show` work over http://.
    - Alternative: only what the SDK refuses itself (the `/api/crypto/`
      calls).
    - Where: c/src/main.c `crypto_url_ok`.
30. **Firmware check order.**
    - Default: one unauthenticated version GET after the local checks
      (and the prompt), before the login or first request. A usage error
      therefore sends nothing. `status` judges from its single version
      read.
    - Alternative: check at connect, before the local checks.
    - Where: tool_auth.c `hem_tool_firmware_gate`; status_cmd.c.
      REQ-TOOL-031.
31. **hpke seal / open extras.**
    - Default:
      - `--peer-pub` lengths are checked against a local KEM table, so a
        wrong length is refused before any request;
      - a seal/open 403 makes one diagnostic `keymgmt/get`, so the
        message can say "is no HPKE KEM" or "lacks mode HPKE" (still
        exit 1);
      - an `hpke open` 406 is exit 3; other 406s stay 1.
    - Where: c/src/hpke_cmd.c.

### F. Per-command behaviour

32. **`--policy`.**
    - Default: takes the device's names verbatim (`raw_ecdh_enabled`,
      `pubkey_in_search`, `pubkey_in_list`, comma list, or `none`). The
      default is `none`. `raw_ecdh_enabled` prints a warning. The live
      job's matrix passes names.
    - Alternative: numeric masks; another default (does the Manager
      default to one?).
    - Where: c/src/init_cmd.c `hem_policy_parse` / `hem_policy_format`;
      wizard.c. REQ-TOOL-034.
33. **init next step.**
    - Default: init-device / init-wizard name `hem-tool --url
      http://<host> tls-recover` as the next step. Firmware 1.3.x is
      HTTP-only after an init. This reverses the 2026-10-10 "remove any
      hints about recovery" decision, which was taken on 1.2.2 evidence.
    - Alternative: keep the rev 3 wording.
    - Where: init_cmd.c, wizard.c. REQ-TOOL-021 rev 6, OPEN criterion.
34. **init CSR.**
    - Default: `--gen-csr` / `--csr-out` writes PEM (64-column fold) from
      the device's base64 DER.
    - Alternative: pass the base64 DER through.
    - Where: init_cmd.c `write_csr_pem`.
35. **logs key.**
    - Default: always sends a host challenge (the device-nonce form is
      dropped), verifies the proof locally, and exits 3 when invalid.
    - The host RNG is a new platform dependency (getrandom /
      BCryptGenRandom / /dev/urandom, bcrypt linked on Windows).
    - Where: c/src/logs.c `hem_logs_key_run`; osrand.c;
      c/CMakeLists.txt.
36. **Mode allowlists.**
    - Default:
      - keys gen accepts six mode literals (ECDH, ExDSA, ECDH,ExDSA,
        ECDH_RAW, ECDH_RAW,ExDSA, HPKE);
      - a NIST curve without `--mode` gets ECDH,ExDSA with a note;
      - keys import refuses every mode containing HPKE or ECDH_RAW (the
        draft named three literals).
    - Where: c/src/keys.c, keys_import.c `mode_refused`.
37. **otp derive.**
    - Default: an OTP-specific command (target type SHA1, the HKDF recipe
      on its help page). There is no general `keys derive`.
    - Alternative: add `keys derive TYPE`, or only that.
    - Where: c/src/otp_cmd.c `hem_otp_derive_run`,
      `hem_otp_derive_help`.
38. **otp defaults.**
    - Default:
      - TOTP uses the device clock (a 409 is exit 16 with "if the device
        clock is not set: run hem-tool checkin, or pass --time now");
      - `otp verify` window 1;
      - the code is read from stdin / `--in` and never from argv;
      - counter + window must stay below 2^31, with a help line (firmware
        1.3.1 misreports larger steps).
    - Alternative: the host clock; window 0.
    - Where: otp_cmd.c, registry.c.
39. **otp derive empty salt (conflicts with REQ-TOOL-040).**
    - Default: an empty `--salt` value (`hex:`, `text:`) is exit 2,
      against REQ-TOOL-040's general "empty = absent". The SDK refuses a
      given empty salt, and silently deriving another seed would be a
      footgun.
    - Alternative: follow REQ-TOOL-040, or add this exception to
      REQ-TOOL-050's text.
    - Where: otp_cmd.c.
40. **defrag start confirmation.**
    - Default: two tiers.
      - Nothing is lost: y/N, and `--yes` skips it.
      - Broken ranges: the typed hostname, and `--yes` does not skip it.
    - Nothing to reclaim is exit 0 with nothing sent.
    - Invalid records are exit 16 (withheld).
    - The warning and the question go to stderr.
    - With `--wait`, a recent restart is settled first.
    - Alternative: always the typed hostname (like wipe-device), or no
      prompt (like reboot); a distinct code for "nothing done".
    - Where: c/src/defrag_cmd.c `confirm`, `hem_defrag_start_run`.
41. **defrag check output.**
    - Default:
      - exit 3 on a fault;
      - an absent member prints "-";
      - the "(the keys in them are lost)" note only when broken > 0;
      - a "reclaimable: yes" line for the duplicates-only report.
    - Alternative: always exit 0.
    - Where: defrag_cmd.c `hem_defrag_print_report`.
42. **Auth class of defrag start and config.**
    - Default: any bearer (the SDK says `system:config` from any role).
      The `--mobile` check on hardware with a paired phone is still
      open.
    - Alternative: passphrase only, if the device refuses a mobile
      bearer.
    - Where: registry.c rows. REQ-TOOL-019 rev 5, REQ-TOOL-052.
43. **sign with ML-DSA.**
    - Default:
      - the ML-DSA mode literals go through `--alg`;
      - an ML-DSA key without `--alg` signs pure ML-DSA with no mode
        member;
      - `--deterministic` with ML-DSA is exit 2;
      - `--p1363` with a non-ECDSA signature is exit 2.
    - Where: sign.c.
44. **verify key read.**
    - Default: the key is read only when needed (no `--alg`, or an ECDSA
      `--alg` with a DER signature). The draft said "reads the key's type
      first".
    - Where: c/src/verify_cmd.c.
45. **status firmware upgrade line.**
    - Default: `status` prints `firmware: upgraded since power-up` as a
      second "firmware:" line.
    - On firmware below 1.3.0, status prints its report and then exits
      15.
    - Where: c/src/status_cmd.c.
46. **The live suite and the CI job.**
    - Default:
      - policy-dependent tests assert the outcome instead of skipping
        (the job fails on a skip);
      - the job's init uses `--master-file` (a 0600 file), not
        EHEM_MASTER_SECRET_HEX;
      - there is no separate `checkin` step (init-device checks in
        itself);
      - the `disruptive` label is empty and never run in CI;
      - the disposable wipe re-init uses a host-random master secret and
        restores user / e-mail / hostname / policy.
    - Where: c/tests/support/hem_live.h, c/tests/disposable/*,
      .github/workflows/c-ci.yml `live`. REQ-PKG-004 rev 3, REQ-PKG-005
      rev 3.
47. **`./dev playground`.**
    - Default: copies the tracked files of `../../hem-playground` at the
      CI pin into its own compose project / image tag
      (`HEM_PLAYGROUND_ANY_COMMIT=1` overrides the pin check).
      `./dev test disposable` is refused without `--playground`.
    - Where: c/dev.

### G. Findings that need a decision (not defaults; reported, not fixed)

48. **`keys types` hints are stale.** The hints still point AES, HMAC,
    X25519 / NIST key agreement and ML-KEM at SDK functions ("SDK
    ehem_ecdh", "SDK ehem_encrypt / _decrypt, ehem_wrap / _unwrap", "SDK
    ehem_hmac") although hem-tool 2.0 has `ecdh`, `cipher`, `mac` and
    `verify`. REQ-TOOL-027 rev 4's criteria are met, since its hint list
    predates round 3.
    - Proposal: name the new commands in the hints and extend REQ-027's
      list.
    - Where: c/src/keytypes.c.
49. **Missing tag for REQ-PKG-005.** No code tag carries
    `implements: REQ-PKG-005`: c-ci.yml line 216 says "# REQ-PKG-005
    (draft): ..." without the keyword. The TRACE cell is therefore "in
    progress" (test tags only).
    - Proposal: a one-word comment fix in .github/workflows/c-ci.yml
      during STEP-T2-110.
50. **Revision mismatch for REQ-PKG-004.** Code comments cite
    "REQ-PKG-004 rev 4 - draft" (c/tests/CMakeLists.txt,
    c/tests/physical/CMakeLists.txt, c/tests/disposable/CMakeLists.txt,
    .github/workflows/c-ci.yml), but the draft is rev 3.
    - Proposal: align the comments, or the revision, at approval.
51. **conformance/README.md range was stale.** The `exit-codes.json` row
    said "REQ-TOOL-003 ... 054", while the JSON `$comment` says "...
    066". The docs pass of 2026-12-05 corrected it in the working tree
    (docs-changed.txt); no decision needed beyond committing it with
    STEP-T2-120.

### H. Release-gate rules (from the doc check of 2026-12-05)

The doc check found the gate texts disagreeing with each other. Claude
picked one rule for each and used it in ARCHITECTURE.md section 7 T2,
revised/REQ-PKG-003, c/docs/RELEASING.md and the steps STEP-T2-130 /
140. Each needs the user's confirmation.

52. **rc smoke test: which platforms.**
    - Default: the published Linux asset is smoke-tested against a
      virtual HEM (the gate condition). The Windows asset is covered by
      the release job's own asserts (`--version`, the closed port, the
      `OPENSSL_CONF` control); a hand run by the user is welcome but is
      not a gate condition.
    - Alternative: both platforms, as at the T1 gate (the user ran
      Windows then).
53. **An rc on the final SDK before c-v2.0.0.**
    - The conflict: c/docs/RELEASING.md requires "an rc of the same code
      was tested" before a final tag, and moving the pin to the SDK's
      final 2.0.0 changes the shipped binary. Decision (1) does not
      require an extra rc.
    - Default: a `c-v2.0.0-rcN` built on the final SDK pin and
      smoke-tested like rc1, before the final tag (STEP-T2-140 DoD).
    - Alternative: an explicit exemption in RELEASING ("a pin move from
      the SDK's rc to its final of the same version needs no new rc").
54. **The `live` job on the rc tag.** c-release does not wait for C CI's
    `live` job: both start on the tag push, so the pre-release is
    published even when `live` fails.
    - Default: STEP-T2-130 records "live green on the tag" (run id); if
      it fails, the pre-release is deleted (the tag too, if the user
      wishes) and the fix ships as the next rc.
    - Alternative: make c-release wait for `live` (a workflow change,
      i.e. code - not done).
55. **init-device help: the disk0 default (code; FIXED 2026-12-05 after the doc check).**
    The help of `init-device` says "default 8388608 sectors (4 GiB), the
    SDK's own value: the device needs one and neither it nor the SDK has
    a default", and the option line "(default 8388608 - the SDK's own;
    ...)". That contradicts itself. ARCHITECTURE.md section 1 item 14 and
    decision (6) call it hem-tool's default, the value the SDK's
    disposable init uses.
    - Proposal: reword the help to "default 8388608 sectors (4 GiB) -
      hem-tool's default, the value the SDK's disposable init uses; the
      device and the SDK have none".
    - Where: c/src/registry.c (the `init-device` page); a help-text
      change, `conformance_sync` unaffected.
    - Done: the option line now reads "(default 8388608 = 4 GiB,
      hem-tool's value: the device needs one, the SDK has no default)"
      and the page "defaults to 8388608 sectors (4 GiB), hem-tool's
      value: ..."; test_registry.c pins the new wording. Nothing to
      decide unless you want another value (decision (6)).
