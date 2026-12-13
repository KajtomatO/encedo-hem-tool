# encedo-hem-tool — architecture

**TL;DR.** `hem-tool` is the command-line client of the
[Encedo HEM](https://ence.do) network cryptographic device: every operation
the device offers, drivable by hand and by scripts, with a fixed set of
commands, flags and exit codes. This repository holds **one specification**
of that CLI (`requirements/`, the `TOOL` area) and **its implementations**,
one per language SDK, each in its own directory with its own build, tests,
version and releases. Today there is one: **`c/`**, on the C SDK
[encedo-hem-c-api](https://github.com/KajtomatO/encedo-hem-c-api). The
specification and the C sources came from that SDK repository at its 1.2.0
(user decision 2026-10-27: hem-tool is its own deliverable).

**hem-tool 2.0.0 (milestone T2, §7) is in preparation:** the C
implementation on SDK encedo-hem-c-api **2.0.0** (the final release,
pinned 2026-12-13), which supports devices on firmware **1.3.x** only,
with the device's 2.0 feature set bound: HPKE, X-Wing, KDF, HOTP/TOTP,
ECDH, HMAC, AES / ChaCha20 ciphers and key wrap, attestation, key import,
the storage reclaim and the device policy (user decisions of 2026-12-05,
§1). It is implemented on `development` and verified on the virtual HEM
(hem-playground); `c-v2.0.0-rc1` (on the SDK's 2.0.0-rc1) is published as
a pre-release, and `c-v2.0.0-rc2` on the final SDK is next. The user
answered the T2 decisions and approved its impact analysis on
2026-12-13; its requirements (all at `draft`) and its decomposition await
the user's approval.
**hem-tool 1.3.0 stays the release for devices on firmware 1.2.2.**

## 1. Decisions (fixed)

User decisions of 2026-10-27, after the SDK's 1.2.0 release:

1. **Separate deliverable.** hem-tool is released from this repository, on
   its own version line and tags; the SDK's releases carry no hem-tool
   binaries from SDK 1.2.1 on (the SDK's next version — user decision
   2026-10-28).
2. **Monorepo for several implementations sharing one requirements set.**
   `requirements/` and `conformance/` are language-neutral; each
   implementation lives under its directory (`c/` now; `js/`, `python/`
   may follow). A requirement has one specification status and one
   implementation state per implementation (REQUIREMENTS-MANAGEMENT.md §3.2).
3. **Versions and tags per implementation.** The C tool continues the
   version line users know: **1.3.0** first; tags `c-v<version>[-rcN]`;
   assets keep their names, `hem-tool-<version>-<os>-x86_64.{tar.gz,zip}`.
   `--version` prints the tool's version first and the SDK version it
   embeds on a second line.
4. **One-file binaries only (C).** OpenSSL and libcurl linked in, no
   companion library. The wolfSSL `-shared` tool of 1.0–1.2, its companion
   asset, the Windows delay-load import and the missing-DLL message
   (REQ-TOOL-026) are not carried over.
5. **The C implementation consumes the SDK two ways** (§5.1): as a git
   submodule pinned to the SDK release tag for its build and tests (the
   tests need the SDK's hidden test seams and fake transport, which exist
   only in a static SDK built from source), and as the SDK's published static
   package for the release binary (`find_package(encedo-hem)` of the
   checksum-verified `encedo-hem-<version>-<os>-x86_64` asset of the same
   version). One declared pin, `c/cmake/sdk-version.cmake`.
6. **Fresh import, no history.** The first commit of this repository holds
   the sources as they were in encedo-hem-c-api at `v1.2.0`; their history
   up to then is that repository's.
7. **Process carried over** from the SDK (REQUIREMENTS-MANAGEMENT.md),
   with the per-implementation matrix; the 27 `REQ-TOOL` requirements keep
   their ids and texts.
8. **Every implementation is a thin consumer of its SDK's public API** —
   it reaches no SDK internals (the C rule since the SDK's first milestone,
   now REQ-PKG-002 with a gate).

User decisions of 2026-12-05, after the SDK's 2.0.0-rc1 (hem-tool 2.0.0,
milestone T2):

9. **hem-tool 2.0.0, for firmware 1.3.x.** Release candidates are tagged
   `c-v2.0.0-rcN` on the SDK's `2.0.0-rcN`; an rc may be proven on the
   virtual HEM (hem-playground) only. The final `c-v2.0.0` comes only after
   the SDK's final `v2.0.0` is pinned **and** an attended run on a physical
   device on firmware 1.3.x.
10. **A CI `live` job mirroring the SDK's:** on `workflow_dispatch` and
    `c-v*` tags; one leg per device policy - none, and all three; each leg
    runs the `integration` label, then `disposable`, on a module the job
    created. cert-install's live test moves to a `physical` label that
    never runs in CI (§4).
11. **Exit codes:** 15 = the device firmware is below 1.3.0 or its version
    cannot be read; 16 = the device is busy or its state forbids the
    operation, with two exceptions kept - `init-device` / `init-wizard`
    exit 3 (already initialised) and `ext pair` exit 4; a request the
    device rejects with HTTP 400 keeps exit 1.
12. **Scope "everything bound":** the 2.0 features of the existing
    commands; the new commands `hpke`, `xwing`, `kdf`, `otp`, `defrag`,
    `config`; and a second set: `ecdh`, `verify`, `mac`, `cipher` (with
    `wrap` / `unwrap`), `attest`, `keys import`.
13. **`--passphrase`, `--master-words` and `--master-secret-hex` are
    REMOVED in 2.0.0:** each is refused with exit 2 naming its replacement;
    the passphrase is asked on the terminal with the input hidden when
    `EHEM_PASSPHRASE` is not set (REQ-TOOL-067, draft).
14. **`init-device --disk0-size` default** ("Refer default in
    encedo-manager", answering "what should the disk0 default be"): Encedo
    Manager's rule (encedo-manager 05cf964, `app/views/personalise.js`
    `start()`, `app/session.js`). Without `--disk0-size`, init-device and
    init-wizard read the device status once; the card size is the sum of
    its storage entries in whole GiB, and disk0 is a quarter of it,
    rounded, clamped to 1 ... card - 1 GiB (64 GiB -> 16 GiB). With the
    card size unknown or under 2 GiB (an EPA, the card not mapped yet, an
    unreadable status) hem-tool sends its own fallback, 8388608 sectors
    (4 GiB, the 1.x value; the Manager's form sends 1 GiB there - the
    user kept 4 GiB, 2026-12-05, DECISIONS-TO-CONFIRM item 56). The SDK cannot omit the value
    (`storage_disk0size` "REQUIRED (> 0)", `include/ehem/auth.h`); the
    progress line names where it came from (REQ-TOOL-021 rev 7-8, draft).
15. **The release waits for the `live` job** ("Make release wait"): no
    release or pre-release is published unless the `live` job passed on
    both policy legs on that same tag. The job is the reusable workflow
    `c-live.yml`; C CI calls it on a dispatch, C release on `c-v*` tags,
    and its `release` job needs it (REQ-PKG-005 rev 4-5, REQ-PKG-003
    rev 5-6, drafts).

User decisions of 2026-12-13, answering the T2 proposal and the rc1 round
(`workplan/T2-proposal/DECISIONS-TO-CONFIRM.md`):

16. **No cap on the top-level help** ("I do not see a need  to reducue it
    so, it can be bigger"): the 45-line cap and its compactions are gone
    (section 3; REQ-TOOL-020 rev 7-8).
17. **An empty passphrase is sent** ("allow """): the login sends it and
    the device decides; only `init-device`, which sets the passphrase,
    refuses an empty one (section 3; REQ-TOOL-067 rev 2).
18. **Nothing outside this repository**: `c/dev` and every other file
    reference no sibling checkout - the device credentials file is
    `hem.env` at the repository root, the playground is cloned from
    GitHub at the pin (section 5.1; REQ-PKG-004 rev 4).
19. **A URL without `https://` or `http://` is refused** with a message
    saying which is required and where `http://` is allowed (section
    3; REQ-TOOL-068, new).
20. **The SDK's final 2.0.0 is pinned** (with hem-playground `c740331`,
    the commit its v2.0.0 live job pins), and `c-v2.0.0-rc2` is the rc on
    it before the final tag (REQ-PKG-001 rev 3, REQ-PKG-003 rev 6,
    REQ-PKG-005 rev 5). Every other default of the proposal was accepted
    as written.

**The 1.x line.** hem-tool 1.3.0 (on SDK 1.2.0) stays the release for
devices on firmware 1.2.2; hem-tool 2.x refuses those devices with exit 15
and names 1.3.0. There is no maintenance branch - a 1.x fix would need a
decision of its own.

**Approval state.** Decisions 9-20 change §3-§5 below, and §3-§5 are
what approved requirements trace to: these section edits are changed
items of the T2 impact analysis (REQUIREMENTS-MANAGEMENT.md §6.2,
`workplan/T2-proposal/IMPACT-ANALYSIS.md`), which the user approved on
2026-12-13. Its revised texts of REQ-TOOL-003 ... 012, 014 ... 016,
018 ... 023, 027, 028 and REQ-PKG-001 / 003 / 004 replaced their files in
`requirements/` at status `draft` (REQ-TOOL-013, 017, 024 and 025 keep
their approved texts); with the new REQ-TOOL-031 ... 068 and REQ-PKG-005
they wait for the user's approval. The defaults Claude chose where the
decisions left a question open are listed in §7 T2; the user confirmed
them on 2026-12-13 except the two of decisions 16 and 17.

## 2. Specification and conformance

- `requirements/REQ-TOOL-*.md` say what every hem-tool does: the commands
  (§3), their options, output, exit codes (`conformance/exit-codes.json`),
  the protected-key policy, the pairing QR payload
  (`conformance/qr-payload.json`). They name behaviour, never a library.
- `requirements/REQ-PKG-*.md` say how an implementation is built, tested,
  packaged and released; most carry `applies_to`.
- `conformance/` pins the bytes where a requirement has an exact answer
  (REQ-TOOL-030): the pairing QR payload and the exit codes, and from 2.0.0
  the `BYTES` value prefixes and the `hpke` / `cipher` envelopes
  (`conformance/README.md`). Every implementation's tests check against
  these files or carry copies a gate compares (C: `conformance_sync`). A
  vector changes only through its requirement (§6.2 of the process).
- The SDK repository stays the ground truth for device behaviour and for the
  SDK API the C implementation calls (REQUIREMENTS-MANAGEMENT.md §8).

## 3. The CLI

What a user gets, in every implementation. The 1.x CLI (hem-tool 1.3.0)
moved here from encedo-hem-c-api's ARCHITECTURE.md §8 at 1.2.0; hem-tool
2.0.0 (§1 decisions 9-15) is described with what changed marked **2.0**.
The 2.0 texts are drafts: revisions of REQ-TOOL-003 ... 012, 014 ... 016,
018 ... 023, 027 and 028 (REQ-TOOL-013, 017, 024 and 025 are unchanged) and
the new REQ-TOOL-031 ... 068 (§7 T2).

- **Grouping and help** (REQ-TOOL-017/019/020). Commands are grouped by
  what they need - none (`status`, `checkin`, `init-device`, `init-wizard`,
  `keys types`), any bearer, passphrase or `--mobile` (`keys
  list|pub|gen|import|rm|update`, `sign`, `verify`, `random`, `ecdh`,
  `mac`, `cipher`, `hpke`, `xwing`, `kdf`, `otp`, `attest`, `logs`, `ext
  list|login`, `config`, `selftest`, `defrag`, `reboot`), or a passphrase
  only (`ext pair` - the device demands `sub="U"` for pairing changes;
  `wipe-device` and `recovery` - config writes). A "manual recovery"
  section lists the building blocks of `recovery` (`cert-install`,
  `tls-recover`). **2.0** lists 47 commands on the top-level page by
  folding a family onto one line per auth group (`keys`, `mac`, `cipher`,
  `hpke`, `xwing`, `otp`, `attest`, `logs`, `ext`, `defrag`), every line
  within 80 columns, and closes with one row per common exit code. The
  1.x 45-line cap is gone (section 1 decision 16; 57 lines on
  2026-12-13).
  `hem-tool help <command>` (= `<command> --help`) is the per-command page;
  **2.0** gives each page an "exit codes:" section.
- **Firmware (2.0, REQ-TOOL-031).** hem-tool 2.x supports firmware 1.3.0
  and later. Every command that talks to the device reads the firmware
  version after its local checks and before it signs in; a version below
  1.3.0, or none readable, ends the run with exit 15 and a message naming
  hem-tool 1.3.0. `status` prints its report first, then exits 15.
- **Exit codes** (`conformance/exit-codes.json`). Every command shares: 0
  success; 1 failure (device, cloud or login error, including a request the
  device rejected with HTTP 400); 2 usage error, refused before anything
  was sent (**2.0**: also an option the command does not take, and a
  removed flag - REQ-TOOL-037/039); 12 the crypto library (REQ-TOOL-024);
  13 / 14 `--mobile` not answered / rejected; **2.0**: 15 firmware, 16 the
  device's state forbids the operation (HTTP 409 / 503: busy, formatting,
  not initialised, a fault, storage full, an object that exists, a
  read-only record - REQ-TOOL-032) except `init-device` / `init-wizard` 3
  (already initialised, confirmed by a status read) and `ext pair` 4. Each
  command's own codes are on its help page.
- **Credentials.** The device URL from `--url` / `EHEM_URL` (default
  `https://my.ence.do`). **2.0:** a URL that does not start with
  `https://` or `http://` and a host (`prod.ence.do`, `ftp://...`, a
  misspelt scheme, blanks around it) is exit 2 before anything is sent;
  the message names the source, says `https://` or `http://` is required,
  gives the URL to use, and lists the commands that take `http://` (a
  device without its TLS certificate: uninitialised, wiped, or HTTPS
  lost) and those that need `https://` - one table with the `http://`
  refusal of the key and crypto commands; the scheme is accepted in any
  case (REQ-TOOL-068). **2.0:** the passphrase comes from
  `EHEM_PASSPHRASE` or a hidden prompt on the terminal (`/dev/tty`;
  `CONIN$` on Windows), asked once per run after the local checks and
  before the firmware check - `init-device` asks twice, `cert-install` only
  once an install is needed; with no terminal the run ends with exit 2
  (REQ-TOOL-067). An empty answer is sent like any other passphrase and
  the device decides (a 401: exit 1), except by `init-device`, where it
  would become the device's passphrase (exit 2); an empty
  `EHEM_PASSPHRASE` counts as unset (section 1 decision 17). `--passphrase`,
  `--master-words` and
  `--master-secret-hex` are removed: exit 2, the value never echoed, the
  message naming the replacement (`EHEM_PASSPHRASE`, the prompt or
  `--mobile`; `EHEM_MASTER_WORDS`, `EHEM_MASTER_SECRET_HEX` or
  `--master-file FILE`). `--mobile` takes a push confirmation instead of a
  passphrase (exit 13 = no answer, 14 = rejected); **2.0**: one push per
  command, naming the scopes the command needs (REQ-TOOL-018/033).
- **Values and outputs (2.0).** A `BYTES` option value carries a mandatory
  prefix - `hex:`, `b64:`, `file:` or `text:`; an unprefixed value is exit
  2 and an empty one counts as not given (REQ-TOOL-040,
  `conformance/byte-values.json`). Secret outputs - a decrypted plaintext,
  a shared secret, derived or unwrapped key material - go to stdout, with a
  warning first when stdout is a terminal, or to `--out FILE`, which must
  not exist and is created with mode 0600 (on Windows the folder's ACL); an
  existing path is exit 2 (REQ-TOOL-038). Non-secret outputs (`hpke seal`,
  `cipher encrypt`, `--ct-out`) may overwrite. Key and crypto operations
  refuse an `http://` URL (exit 2, nothing sent).
- **Envelopes (2.0).** `hpke seal` writes and `hpke open` reads a text
  envelope `hem-tool-hpke-v1` (suite, enc, ct); `cipher encrypt` / `cipher
  decrypt` likewise `hem-tool-cipher-v1` (alg, iv, tag, ct) - pinned by
  `conformance/hpke-envelope.json` and `conformance/cipher-envelope.json`
  (REQ-TOOL-043/061). The raw parts (`--enc` / `--ct`; `--ct --alg --iv
  --tag`) interoperate with other implementations of the algorithms.
- `cert-install` (REQ-TOOL-003): harvests the cloud certificate from the
  check-in exchange, skips if the device already serves it, else
  authenticates, installs, **reboots**, waits and verifies — one distinct
  exit code per failure mode. **2.0:** firmware 1.3.1 stores a delivered
  certificate during the check-in itself; cert-install then only reboots
  and verifies. `tls-recover` (REQ-TOOL-015) restores HTTPS after a wipe
  or an initialisation via the provisioning cloud (**2.0**: `init-device`
  names it as the next step); `recovery` (REQ-TOOL-023) is the
  diagnose-then-remediate orchestrator over `checkin`, `cert-install` and
  `tls-recover` — a single check-in attempt, no polling.
- **Keys.** `keys list` marks the protected set (**2.0**: `--pubkey` adds
  each key's public key when the device policy `pubkey_in_list` is set);
  `keys rm` removes by `--all` or `--label-prefix`, never touching
  protected keys in bulk — removing one requires naming its exact label
  **and** typing the literal `YES` at a per-key prompt; `--yes` is
  deliberately ignored for them (REQ-TOOL-004/005/006). **Protected** in
  1.x (mirrors the Python `wipe_keys.py`): labels exactly `TLS PrivateKey`
  / `TLS Certificate`, or containing `(Android)` / `(iPhone)` — the paired
  phones. **2.0** classifies by what the record is - the device's system
  records (types `GENERIC_DER`, `CERT`, `DER-PKEY`: the TLS key and
  certificate, the attestation key) and the paired authenticators (descr
  starting `EXTAID`) - plus the 1.x labels (REQ-TOOL-005 rev 3, draft).
  `keys gen` (with the key-type table of `keys types`, REQ-TOOL-027; the
  NIST-mode default lives in the tool; **2.0**: 24 types, SHA1 for OTP
  seeds, the modes `ExDSA`, `ECDH`, `ECDH_RAW`, `HPKE` and their
  combinations, labels 1..64); **2.0** `keys import` (a peer's public key,
  REQ-TOOL-066); `keys update` (**2.0**: per field - an option not given
  keeps the stored value); `keys pub` (REQ-TOOL-007 ... 011).
- `sign` (**2.0**: the ML-DSA modes and `--sigctx`, `--deterministic`
  ECDSA; ECDSA output stays DER, `--p1363` prints r||s) and **2.0**
  `verify` (exit 3 = not valid, REQ-TOOL-055); `random` (**2.0**: the
  device's random generator without a key, 1..8192 bytes; `--kid`
  removed); `logs list|get|key` (**2.0**: `logs key` sends a host
  challenge and verifies the device's proof locally, exit 3 when it does
  not verify); `selftest`; `reboot` (REQ-TOOL-008 ... 014).
- **Crypto commands (2.0).** `ecdh` - the raw shared secret (the device
  gives it only under the policy `raw_ecdh_enabled` or to a key made with
  mode `ECDH_RAW`, else exit 3), its hash or HKDF output (REQ-TOOL-056);
  `mac gen|verify` - HMAC with a stored or an ECDH-derived key
  (057/058); `cipher encrypt|decrypt|wrap|unwrap` - AES-CBC / AES-GCM /
  ChaCha20-Poly1305 with a stored or an ECDH-derived key, RFC 3394 key
  wrap (059 ... 063); `hpke seal|open` - RFC 9180 to a device key, an
  X-Wing pair or an external public key (041 ... 043); `xwing
  pub|encaps|decaps` (044 ... 046); `kdf` - HKDF or SP 800-108 from an
  HMAC key (047); `otp code|verify|derive` - HOTP / TOTP over a SHA1 seed
  the device derives (verify: exit 3 no match, 4 a replayed step; 048 ...
  050). A refusal by the device that means "did not decrypt / not valid"
  is exit 3 of the command.
- **Device commands (2.0).** `status` adds the health lines (REQ-TOOL-053;
  a reported fault keeps exit 0); `config` prints the configuration and
  the device policy, read-only (054); `defrag check|start` - the reclaim
  report (exit 3 on invalid or broken records) and the reclaim, which
  reboots the device: confirmed by `y`, or by typing the hostname when
  broken ranges would be lost, which `--yes` does not skip (051/052);
  `attest show|token` - the attestation certificate and tokens, printed
  with an UNVERIFIED note (064/065).
- `ext pair` / `ext list` / `ext login` (REQ-TOOL-016): pairing renders the
  QR **in the terminal** — never through a web service, which would leak
  user/email/hostname — with the payload the Encedo Auth app checks
  (`conformance/qr-payload.json`); on a Windows console the rows go out as
  UTF-16 through the console API. `ext login` demonstrates the push-confirm
  login with distinct exit codes for approved / rejected / timeout /
  no-authenticator. Unpairing is plain `keys rm` (the phones are protected).
  **2.0:** a pairing the device refuses for its state (already paired,
  storage full, busy) is exit 4.
- `init-device` and `wipe-device` over the device's init and wipeout
  (attended, or on a disposable module, §4); `init-wizard` (REQ-TOOL-028)
  asks one explained question per setting, hides the passphrase, confirms
  the backup words, and only then runs the init flow; `hostname` defaults
  to `my.ence.do`, the host the default URL points at (REQ-TOOL-017).
  **2.0:** `init-device --policy` sets the device policy once (none, or a
  list of `raw_ecdh_enabled`, `pubkey_in_search`, `pubkey_in_list`; only a
  wipe changes it; the wizard asks three yes/no questions - REQ-TOOL-034);
  the master secret from `EHEM_MASTER_WORDS`, `EHEM_MASTER_SECRET_HEX`,
  `--master-file` or `--master-generate`; the CSR written as PEM; a wait
  for the device's disk format. `wipe-device --factory` also formats a
  PPA's internal disk - the Manager web UI, the TLS files and the audit
  logs, which a classic wipe keeps (REQ-TOOL-035).
- Start of run (REQ-TOOL-024/025): the SDK is initialised explicitly
  before any command; a crypto library that is missing or not the one the
  SDK was built against ends the run with one message and exit 12.
  `--version` reports the tool, the SDK it embeds, the crypto library and
  the transport (compiled against / loaded / how linked).
- Every string the tool prints or compares is 7-bit ASCII (REQ-TOOL-029;
  device-supplied strings are passed through).

## 4. Testing policy

Carried over from the SDK's §9; from 2.0.0 the live labels run on the
**virtual HEM** (hem-playground, firmware `v1.3.1-sim`) as the SDK's do -
locally and in CI (§1 decision 10; REQ-PKG-004 rev 4 and REQ-PKG-005
rev 5, drafts):

- **Unit** (CTest label `unit`, or the implementation's equivalent): no
  network; every command driven through a fake transport with scripted
  device and broker answers, exit codes and output asserted; plus the gates
  (ASCII strings, backend-free tests, public API only, conformance sync;
  **2.0**: usage refusals send nothing, the CI workflow's shape). Run on
  every build, both platforms.
- **Integration** (`integration`): a live device; enabled only when
  `EHEM_TEST_URL` (+ `EHEM_TEST_PASSPHRASE`) is set - otherwise every test
  skips (exit 77), so CI without a device stays green. Tests may
  create/delete any key **except** the protected set; test keys carry the
  `EHEMTEST` label prefix. Targets: the **hosted development module** of
  hem-playground (shared with the SDK's suite - non-destructive only:
  `EHEMTEST` keys, never init, wipe or reboot; never two suites at once,
  since both sweep `EHEMTEST` keys), a **local module** started the CI way,
  or the user's physical device on firmware 1.3.x. A test whose outcome
  depends on the device policy reads the policy and asserts the outcome
  instead of skipping.
- **Disposable** (`disposable`, 2.0): reboot, the storage reclaim, a
  classic and a factory wipe, each followed by a re-initialisation through
  hem-tool's own init code - only on a module **the run created**. The
  SDK's guard (its REQ-TEST-010) admits only `EHEM_TEST_DISPOSABLE=1`, a
  loopback host, no proxy and a `-sim` firmware; the C helper refuses the
  label without its own local module (`./dev ... --playground`).
- **Disruptive** (`disruptive`): mutates the availability of a module its
  operator owns. Attended, never in CI; needs the label opt-in and
  `EHEM_ALLOW_DISRUPTIVE=1`. Empty in 2.0.0: its one test moved to
  `physical`.
- **Physical** (`physical`, 2.0): `cert-install`, which reboots and needs a
  certificate only the real cloud delivers - the user's physical device,
  attended, `EHEM_ALLOW_DISRUPTIVE=1`; it skips on a `-sim` firmware and
  never runs in CI.
- **The CI `live` job** (2.0): the reusable workflow
  `.github/workflows/c-live.yml`, called by C CI on `workflow_dispatch`
  and by C release on `c-v*` tags - the release is published only after
  it passed on the tag (section 1 decision 15). Linux, one leg per device
  policy (none; `raw_ecdh_enabled,pubkey_in_search,pubkey_in_list`). Each
  leg starts a fresh hem-playground
  module at the commit the SDK's live job pins, initialises it with the
  hem-tool binary it built (`init-device --policy` of the leg, a passphrase
  and master secret generated in the job, no repository secret), runs
  `integration`, then `disposable`; a skipped test fails the step; the
  logs are checked for the passphrase and the master secret before they
  are uploaded. No Windows leg.
- **Attended-only**: what neither the fake transport nor the virtual HEM
  can show - `init-wizard` (driven on a local module by hand, no test);
  `ext pair`, `ext login` and `--mobile` (the phone app through the
  api.encedo.com broker); `cert-install` and `tls-recover` succeeding and
  `recovery`'s certificate legs (the real cloud); exit 15 against a device
  on firmware 1.2.x; a device that asks for a reboot after its
  initialisation (`init-device --reboot`); the release binaries' smoke on
  both platforms. The outcome of an attended run is recorded as evidence
  in the owning REQ and step.
- **Pacing.** The SDK's KNOWN-ISSUES record a stall of the firmware 1.2.2
  device under back-to-back load. Firmware 1.3.x needs no pace: as the
  SDK's dev at v2.0.0, `./dev test it` runs unpaced (`EHEM_TEST_PACE_MS`
  sets a pause) and gives a failing test up to 3 attempts
  (`EHEM_TEST_REPEAT`); `--playground` and the CI job run one attempt, so
  a flake shows.

## 5. Implementations

### 5.1 C (`c/`)

- **SDK:** [encedo-hem-c-api](https://github.com/KajtomatO/encedo-hem-c-api),
  public API only (`include/ehem/*.h`). **The pin** is
  `c/cmake/sdk-version.cmake`, two values since SDK 2.0.0-rc1 (an SDK
  release candidate builds as its final version - its `project(VERSION)`,
  CMake package and `ehem_version()` all say `2.0.0` - so only the release
  label tells them apart): `HEM_TOOL_SDK_VERSION 2.0.0` (what
  `find_package(... EXACT)`, the submodule's `PROJECT_VERSION` and the
  `sdk:` line of `--version` must equal) and `HEM_TOOL_SDK_TAG 2.0.0`
  (the submodule's tag `v<label>`, the downloaded package
  `encedo-hem-<label>-<os>-x86_64`; the SDK's final release since
  2026-12-13, `2.0.0-rc1` before). The configure fails when the label is
  neither the version nor the version plus `-rcN`, or when the submodule's
  commit does not carry the tag `v<label>`. Two modes (REQ-PKG-001):
  - `HEM_TOOL_SDK_MODE=submodule` (default): `c/sdk` is the SDK at the
    pinned tag, built from source with its own tests, shared library and
    in-SDK tool off, and linked statically. **2.0:** the SDK's test support
    is its target `ehem::test-support` (`EHEM_BUILD_TEST_SUPPORT`, the
    crypto reference off) - the fake transport and the hidden test seams
    (pinned clock, fast PBKDF2, poll interval, forced crypto mismatch) the
    unit tests link. The crypto backend defaults to OpenSSL (what ships);
    wolfSSL stays a CI leg.
  - `HEM_TOOL_SDK_MODE=package`: `find_package(encedo-hem <version> EXACT)`
    of the SDK's published static package (`libencedo-hem.a` + `libcurl.a`
    + `libssl.a` + `libcrypto.a`, headers, CMake config, `.pc`) - the
    release build; no tests.
- **Targets:** `hem-tool-core` (every command; the CLI, the unit tests and
  the live tests share it), `hem-tool` (`main.c`), the vendored QR encoder
  (Project Nayuki `qrcodegen`, MIT, verbatim — `c/src/vendor/qrcodegen/`).
- **Version:** `project(hem-tool VERSION x.y.z)` -> `HEM_TOOL_VERSION_STRING`
  (**2.0.0** in the working tree); the SDK version comes from
  `ehem_version()`. A bug fix is a patch, a new command or flag a minor, a
  changed exit code or removed flag a major (REQ-PKG-003); moving to a new
  SDK major is a major too.
- **Tests and gates** (§4; REQ-PKG-002/004): `c/tests/unit` - 45 CTest
  entries (2026-12-05 and 2026-12-13): 38 test programs (298 cmocka
  cases on 2026-12-05), the
  forced-mismatch CLI run `tool_startup_cli` and six gates
  (`ascii_strings`, `tests_backend_free`, `public_api_only`,
  `conformance_sync`, `arg_exit`, `ci_workflow`); green with gcc, clang,
  the wolfSSL backend and ASan+UBSan. `c/tests/integration` (10:
  `random`, `keys rm`, keys, sign / verify, the KEMs, kdf / otp, ecdh /
  mac, cipher, attest, system), `c/tests/disposable` (4: reboot, defrag,
  classic and factory wipe), `c/tests/physical` (1: cert-install),
  the `disruptive` label (empty in 2.0.0; no directory), the in-process
  live harness `c/tests/support/hem_live.h`. `c/dev`: `build`,
  `test unit|it|disposable|physical|all`, `ci`, `tool`, `target`,
  `forget`, `playground up|down|status`, `clean`, `help`; `--virtual`
  targets the hosted module, `--playground` a local one (`c/README.md`,
  `./dev help`). **2.0 (2026-12-13):** dev finds the repository from its
  own path and reads the credentials file `hem.env` (git-ignored, at the
  repository root) only when the command's main variable is unset
  (`EHEM_TEST_URL` for the tests, `EHEM_URL` for `tool`); a variable the
  environment sets always wins. With no `EHEM_TEST_URL` the live tests
  ask on the terminal whether to use `EHEM_URL` (and `EHEM_PASSPHRASE`),
  keep the answer for the terminal session, and stop before the build on
  a no or without a terminal; `--use-ehem-url` is the non-interactive
  yes. `./dev target` shows the device and where each value came from;
  `playground up` clones hem-playground from GitHub at the pin.
- **CI** (`.github/workflows/c-ci.yml`): Linux gcc/clang/wolfSSL in submodule
  mode and one package-mode leg against the pinned SDK release; Windows
  MSYS2 UCRT64 submodule and package mode — the latter proves on every push
  that the runner's GCC links the package's archives. Every leg checks the
  pin (version, label, the submodule's tag). **2.0:** the `live` job (§4;
  REQ-PKG-005, draft) - the reusable `.github/workflows/c-live.yml` (`on:
  workflow_call` only, contents read, no concurrency of its own: the
  caller's group governs it), two policy legs, a fresh hem-playground
  module per leg (45 min limit; a local replay of both legs took about
  3.5 min each, 2026-12-05, and about 3.2 min each at hem-playground
  `c740331`, 2026-12-13). C CI calls it on a dispatch only; the
  concurrency group is per event, so a push never cancels a dispatched
  live run. The offline check `ci_workflow` reads all three workflow
  files.
- **Release** (`.github/workflows/c-release.yml`, `c/scripts/release/`;
  REQ-PKG-003): a `c-v*` tag -> `fetch-sdk.sh` downloads and verifies the
  SDK package of the pinned **label** -> `package.sh` builds in package
  mode, asserts (glibc-only / system-DLL-only, no wolfSSL symbol, exact
  `--version` lines, one file in the archive, closed-port and
  `OPENSSL_CONF` controls; **2.0**: the package's README names the pinned
  label, and a final `c-vX.Y.Z` tag on an `-rc` SDK label fails before the
  build), packages `hem-tool-<tag version>-<os>-x86_64/{hem-tool[.exe],
  README.txt, LICENSES/}` (README.txt names the SDK label and the firmware
  the tool supports) -> the job publishes two archives + `SHA256SUMS`,
  pre-release for `-rcN`, the text from the annotated tag. **2.0**: the
  tag run also calls `c-live.yml` (job `live`) and the publishing job
  needs `[linux, windows, live]` - a red or cancelled live leg publishes
  nothing; the workflow reads contents, only the publishing job writes.
  Runners `ubuntu-22.04` (the SDK package's glibc floor) and
  `windows-latest`.
  **Release rules for 2.0** (§1 decisions 9 and 15; REQ-PKG-003 rev 6,
  draft): an rc is tagged after the `live` job is green on the commit
  (a C CI dispatch), is published only after `live` passed again on the
  tag, and is proven on the virtual HEM; the final needs the SDK's final
  release pinned and an attended run on a physical firmware 1.3.x
  device. Bumping the SDK pin and the procedure: `c/docs/RELEASING.md`.
- **Known limitation:** device strings print through the Windows console's
  OEM code page (BACKLOG item 12).

## 6. Layout

```
README.md  LICENSE  ARCHITECTURE.md  REQUIREMENTS-MANAGEMENT.md  KNOWN-ISSUES.md  BACKLOG.md
requirements/        REQ-TOOL-*.md (the CLI), REQ-PKG-*.md (per implementation), TRACE.md (generated)
conformance/         qr-payload.json, exit-codes.json, byte-values.json, hpke-envelope.json,
                     cipher-envelope.json, README.md
workplan/            TEMPLATE.md, todo/ doing/ done/ (T2-proposal/: the T2 plan; its decomposition awaits approval)
scripts/             trace_gen.py + trace_cfg.py (the TRACE generator)
.github/workflows/   c-ci.yml, c-release.yml, c-live.yml (the live job both call)
c/                   the C implementation (a self-contained CMake project)
  CMakeLists.txt  cmake/sdk-version.cmake  dev  README.md  docs/RELEASING.md
  sdk/               submodule → encedo-hem-c-api @ the pinned tag (v2.0.0)
  src/               the commands (hem-tool-core) + main.c; src/vendor/qrcodegen/
  tests/             unit/ integration/ disposable/ physical/ support/ (disruptive: none in 2.0.0)
  scripts/release/   fetch-sdk.sh, package.sh, release-notes.sh
  build*/            build trees; build-playground/ = ./dev playground's clone + module files (git-ignored)
```

## 7. Milestones

- **T1 — the C implementation stands on its own: `c-v1.3.0`** *(planned and
  approved 2026-10-27 together with the SDK's M13, which removes hem-tool
  from encedo-hem-c-api once T1 has shipped; the plan: the SDK repository's
  planning record of that date)*.
  - **A. Skeleton** — the layout above, the SDK submodule at `v1.2.0`, the
    sources moved without the delay-load code, the dev helper, the first
    conformance vectors, the 27 REQ-TOOL files imported (STEP-T1-010).
  - **B. Tests and gates** — the 18 unit tests, the forced-mismatch CLI run
    and the two live tests green under `c/`; `public_api_only` and
    `conformance_sync` added (STEP-T1-020).
  - **C. The tool's own version** — 1.3.0; `--version` with the `sdk:`
    line; remedies without asset names (STEP-T1-030; REQ-TOOL-024/025 revs).
  - **D. Package mode and the release build** — `fetch-sdk.sh`, `package.sh`
    with the asserts of the SDK's one-file packaging, the `c-v` tag rule
    (STEP-T1-040); the workflows (STEP-T1-050).
  - **E. Docs and process** — the REQ set complete (REQ-TOOL-029/030,
    REQ-PKG-001…004), READMEs, RELEASING, KNOWN-ISSUES, BACKLOG, the
    committed TRACE generator (STEP-T1-060).
  - *Out of scope:* any behaviour change of the CLI (BACKLOG items 6–12
    wait); other implementations.
  - **Gate PASSED (2026-10-27):** C CI 6/6 on `development` (run
    40549249453 on 3c1976e) and on the tag (40549324395); the user's
    annotated `c-v1.3.0-rc1` ran c-release 40549324183 (Linux 0:30, Windows
    2:18, publish 0:12) and published the pre-release 425769575 "hem-tool
    1.3.0-rc1" — the two archives and `SHA256SUMS`, re-verified in the
    publish job; attended: the user ran the published Linux and Windows
    binaries (`--version`, `status` under system trust, `ext list`) — "It
    works"; the Linux archive repeated on the dev host (checksum OK,
    glibc-only, `--version` with `sdk: encedo-hem 1.2.0`, `status` →
    firmware v1.2.2-DIAG, `ext list` → the paired phone); docs checklist;
    TRACE with the C column complete (28 verified, 5 implemented with their
    reasons). `c-v1.3.0` = merge `development` → `main` and the annotated
    tag (the user; STEP-T1-070).
  - **Released 2026-10-28:** `development` merged into `main` as 557f31e
    ("Release hem-tool 1.3.0"; the push ran c-release 40726619654 as a dry
    run), the user's annotated `c-v1.3.0` on it ran 40726685046 → release
    426920956 "hem-tool 1.3.0" with `hem-tool-1.3.0-linux-x86_64.tar.gz`,
    `hem-tool-1.3.0-windows-x86_64.zip` and `SHA256SUMS`; the published
    Linux asset smoke-tested on the dev host (checksum, `--version`,
    `status` under system trust, `ext list`). The SDK's M13 may now remove
    hem-tool from encedo-hem-c-api.
  - *Decomposition (2026-10-27):* STEP-T1-010 … 070 in order, 010 and 020
    started together (the skeleton is only proven by the tests).
- **T2 - hem-tool 2.0.0 on SDK 2.0.0 for firmware 1.3.x: `c-v2.0.0-rcN`,
  then `c-v2.0.0`** *(from the user decisions of 2026-12-05, §1 items
  9-15; the work was done ahead of the plan's approval and was committed
  on `development` with the user's grant, 2026-12-05; `c-v2.0.0-rc1` is
  published; the decisions answered and the impact analysis approved
  2026-12-13; the SDK's final 2.0.0 pinned in the working tree the same
  day, `c-v2.0.0-rc2` next)*.
  - **Goal:** every 1.x command working on firmware 1.3.x through SDK
    2.0, every SDK 2.0 binding the scope decision names reachable from the
    CLI, the secret-bearing flags gone, and an rc proven on the virtual HEM
    by a CI job of its own.
  - **A. Port to SDK 2.0.0-rc1** - the submodule at `v2.0.0-rc1`, the
    split pin (version 2.0.0 + label 2.0.0-rc1) in CMake, CI,
    `fetch-sdk.sh` and `package.sh` (with the final-tag rc guard),
    `ehem::test-support`; the firmware check; every unit test on the 1.3.x
    reply shapes; `random` keyless; ECDSA re-encoded to DER; the restart
    wait that accepts a lower uptime (the virtual HEM has no down gap); the
    disk-format wait after an init; `status` moved into `hem-tool-core`.
    Moved to the SDK's final `v2.0.0` on 2026-12-13 (label `2.0.0`,
    hem-playground `c740331` in `c-live.yml`): the SDK changed nothing
    under `src/` since rc1, `include/` only a comment in `system.h`.
  - **B. The common rules** - exit 15 / 16 and a device 400 kept at 1
    (REQ-TOOL-031/032/037); options a command does not take refused (039);
    `BYTES` values (040, `conformance/byte-values.json`); secret outputs
    (038); one sign-in or push per command (033); the top page folded by
    family (within 45 lines until the user dropped the cap, 2026-12-13),
    an "exit codes:" section per page, the conformance gate checking both
    against `exit-codes.json`.
  - **C. The 2.0 features of the existing commands** - keys (`list
    --pubkey`, the protected classifier by type / descr, the `gen` modes
    and SHA1, `update` per field), `sign` (ML-DSA, deterministic, DER /
    `--p1363`), `random` 1..8192, `logs key` with a host challenge,
    `init-device` / `init-wizard` `--policy` and `--master-file`, the PEM
    CSR, `wipe-device --factory`, the `status` health lines, `keys types`
    with 24 rows, `ext pair`'s state refusals (REQ-TOOL-005 ... 028
    revisions, 034 ... 036, 053).
  - **D. New commands** - `hpke`, `xwing`, `kdf`, `otp`, `defrag`, `config`
    (REQ-TOOL-041 ... 054), then `verify`, `ecdh`, `mac`, `cipher` with
    `wrap` / `unwrap`, `attest`, `keys import` (055 ... 066); the envelope
    vectors `conformance/hpke-envelope.json` and `cipher-envelope.json`.
  - **E. Secrets off the command line** - `--passphrase`,
    `--master-words`, `--master-secret-hex` removed (exit 2 naming the
    replacement, checked over every argument before parsing so a value is
    never echoed); the hidden passphrase prompt (REQ-TOOL-067). With them
    (2026-12-05, after rc1): the `--disk0-size` default is Encedo
    Manager's rule, from one status read (§1 item 14; REQ-TOOL-021 rev 7,
    REQ-TOOL-028 rev 9).
  - **F. Live tests and the CI live job** - eight new integration tests
    driving `hem-tool-core` in process, the `disposable` and `physical`
    labels, `reboot` moved into the core, `./dev playground`,
    `--virtual`, `--playground`; the `live` job and its offline check
    `ci_workflow` (REQ-PKG-004 rev 3, REQ-PKG-005). Restructured
    2026-12-05 after rc1 (section 1 decision 15): the job is the reusable
    `c-live.yml`, called by `c-ci.yml` on a dispatch and by
    `c-release.yml` on `c-v*` tags, whose release job needs it;
    `ci_workflow` checks all three files (REQ-PKG-005 rev 4, REQ-PKG-003
    rev 5).
  - **G. The round of 2026-12-13** (the user's answers and requests,
    section 1 decisions 16-20) - the top page without a cap, every line
    within 80 columns, one row per common exit code (REQ-TOOL-019 rev 6, 020
    rev 7-8, 028 rev 10); an empty passphrase sent (REQ-TOOL-067 rev 2); a
    URL without `https://` / `http://` refused with the commands that take
    `http://` (REQ-TOOL-068, new); `c/dev` reworked - no path outside the
    repository, `hem.env` at the root loaded the SDK's way, the question
    before the live tests use `EHEM_URL`, `--use-ehem-url`, `target`,
    `forget`, a wider help listing every variable, the playground cloned at
    the pin (REQ-PKG-004 rev 4); the SDK's final 2.0.0 and hem-playground
    `c740331` pinned (REQ-PKG-001 rev 3, REQ-PKG-003 rev 6, REQ-PKG-005
    rev 5).
  - *Evidence so far (2026-12-05):* unit 45/45 with
    gcc, clang, wolfSSL and ASan+UBSan; the `live` job replayed step by
    step on the dev host, both legs integration 10/10 + disposable 4/4
    (about 3.5 min a leg, logs leak-free); `./dev test it --virtual` on the
    hosted module 10/10; hand runs of every new command on the hosted and
    local modules with the results checked independently on the host
    (signatures, ECDH / HKDF, HMAC, cipher and key-wrap round trips, HPKE
    against an independent RFC 9180 implementation, X-Wing, HOTP / TOTP,
    attestation tokens) - no mismatch; `package.sh` against the
    2.0.0-rc1 package passes, and refuses a final `c-v2.0.0` on it. On
    GitHub: C CI green on `development` (push 47525713889, dispatch with
    both live legs 47525772087), on the tag 47526932548 (live both legs),
    C release 47526932611 (the pre-release; Windows built and its
    release-job asserts passed); the published Linux binary smoke-tested
    against a fresh local playground (STEP-T2-130). Not yet: the reusable
    `c-live.yml` shape on GitHub (rc1 ran the earlier in-file job),
    Windows executed against a device, a physical device.
  - *Evidence 2026-12-13 (the working tree on the final SDK pin,
    uncommitted):* unit 45/45 with gcc, clang, wolfSSL and ASan+UBSan;
    package mode against the published SDK 2.0.0 package (`fetch-sdk.sh`
    checksum OK; `package.sh` with `RELEASE_TAG=c-v2.0.0-rc2`: glibc
    only, no wolfSSL, `--version` `hem-tool 2.0.0` / `sdk: encedo-hem
    2.0.0`, the closed-port and `OPENSSL_CONF` controls); the `live` job
    replayed with the new `./dev` on hem-playground `c740331` (cloned from
    GitHub), both policy legs integration 10/10 and disposable 4/4, one
    attempt per test, no skip; by hand on that module: a scheme-less URL
    refused with exit 2 and nothing sent, an empty prompt answer sent and
    refused by the device (exit 1).
  - *Specification:* REQ-TOOL-031 ... 067 and REQ-PKG-005 are new (and
    REQ-TOOL-068 since 2026-12-13), in `requirements/` at status `draft`.
    The user approved the section 6.2 impact analysis on 2026-12-13; the
    revisions of the approved REQ-TOOL-003 ... 012, 014 ... 016, 018 ...
    023, 027, 028 and REQ-PKG-001 / 003 / 004 replaced their files at
    `draft`, and `scripts/trace_cfg.py` marks their C cells
    needs-reverify; section 8 of the analysis (approved the same day) put
    REQ-TOOL-024 / 025 at `draft` for the dropped 45-line cap wording.
    Next: the user's approval of the 65 drafts.
  - *Defaults Claude chose, confirmed by the user on 2026-12-13
    (DECISIONS-TO-CONFIRM.md; "Rest is accepted.") except the help cap
    (dropped, section 1 decision 16) and the empty passphrase (sent,
    decision 17):* `sign` keeps DER for ECDSA and adds `--p1363`; the
    45-line help cap kept by folding families (dropped); `wrap` / `unwrap`
    under `cipher`; secret outputs refuse an existing path; `BYTES` prefixes
    mandatory; base64 the default output encoding; key and crypto commands
    refuse `http://`; the passphrase asked up front (after the local checks)
    except by `cert-install`, which asks only when an install is needed;
    `defrag start` confirmed in two tiers (`y`, or the typed hostname when
    records would be lost); `defrag check` exit 3 on invalid or broken
    records; `hpke open` exit 3 when it does not open; `status` exit 0 on a
    reported fault; `--policy` names as the device's (`none` the default);
    `init-device` naming `tls-recover` as its next step; `logs key` with a
    host challenge only; `otp derive` as an OTP command (no general `keys
    derive`), TOTP on the device clock, `otp verify` window 1; `attest
    token` drawing a nonce when none is given; one HKDF output per `ecdh`
    run; no `mac gen --out`; config, the status health lines and the
    envelope formats as additions to the scope; the disk0 fallback for a
    card of unknown size or under 2 GiB - hem-tool's 4 GiB, where the
    Manager's form sends 1 GiB (§1 item 14).
  - *Out of scope:* other implementations; BACKLOG items 6-8 and 12; the
    passphrase session of item 9; `fw-upgrade`, `diag/*`, `storage
    unlock|lock`, `shutdown`; a 1.x maintenance branch; a Windows live leg;
    a simulator for the phone (`ext pair` / `--mobile` stay attended).
  - **Gate** (part of the impact analysis the user approved 2026-12-13):
    - **rc** (`c-v2.0.0-rc1`, may be proven on the virtual HEM only): the
      user's push of `development` green on every unit and package leg
      with `live` skipped; a dispatched `live` run green on both legs; the
      user's annotated `c-v2.0.0-rc1` - the `live` job green on the tag
      and c-release publishing the pre-release (3 assets); the published
      Linux asset smoke-tested against a virtual HEM (`--version`,
      `status` showing `-sim`, `keys list`, `random 32`) - the Windows
      asset is covered by the release job's asserts, a hand run by the
      user is welcome but not a gate condition (DECISIONS-TO-CONFIRM item
      52, confirmed 2026-12-05); the docs checklist; TRACE regenerated.
      From the next tag on, c-release runs `live` on the tag itself and
      publishes only after both legs passed (section 1 decision 15): if
      `live` fails on the tag, nothing is published and the fix ships as
      the next rc. (rc1 ran before that: C CI's `live` job beside the
      release run.)
    - **final** (`c-v2.0.0`): the SDK's final `v2.0.0` published and
      pinned (label without `-rc`; done in the working tree 2026-12-13),
      the suite and a dispatched `live` run green on it, and - since the
      pin move changes the shipped binary - a `c-v2.0.0-rcN` built on that
      pin (`c-v2.0.0-rc2`) and smoke-tested as above
      (decision (1) does not require it; DECISIONS-TO-CONFIRM item 53,
      confirmed 2026-12-05); the final tag's own release run publishes
      only after its `live` legs passed; an attended run on a physical
      device on firmware 1.3.x, recorded in the owning REQs -
      `cert-install`, `tls-recover`, `recovery`'s certificate legs,
      `ext pair` / `ext login` / `--mobile`, `init-wizard`, the
      `physical` label; exit 15 shown against a firmware 1.2.x device if
      one is at hand (the user's unit is on 1.2.2 - shown before its
      upgrade, which wipes it, KNOWN-ISSUES); then `development` ->
      `main` and the user's annotated `c-v2.0.0`. (Context, not a gate
      rule: the SDK publishes its final after its own physical run, which
      the attended run here can share.)
  - *Decomposition: proposed 2026-12-05, awaiting approval*
    (REQUIREMENTS-MANAGEMENT.md §5.3; the proposal is in
    `workplan/T2-proposal/`). No step file enters `todo/` before the
    approval; the steps will carry the work above as their evidence.

## 8. Risks

1. **The SDK package's archives vs the release runner's compiler** — the
   package's `.a` files were built by the SDK job's MSYS2 GCC; the tool
   links with the runner's current one. Plain C archives, no LTO, same UCRT:
   low risk; the Windows package-mode CI leg catches drift on every push.
   Fallback: build the release in submodule mode against the SDK's
   `build-deps.sh` prefix. *Retired as a blocker 2026-10-27: the first push's
   Windows package leg (C CI run 40529996276) and the release dry run
   (40530024709) linked the 1.2.0 package's archives cleanly.*
2. **A system OpenSSL found instead of the package's** in package mode —
   `OPENSSL_USE_STATIC_LIBS=ON` and `CMAKE_PREFIX_PATH` first; the ldd /
   objdump asserts fail the job otherwise.
3. **CMake variable leakage between the two projects** (`BUILD_TESTING`,
   the SDK's options) — normal-variable shadowing (CMP0077), checked by
   `ctest -N` listing no SDK tests.
4. **The hidden seams are the SDK's internals** — a future SDK may rename or
   remove them; the pin bump procedure runs the suite first, and the fixture
   headers come from the pinned submodule, never copies. (2.0: the SDK exports
   them as its target `ehem::test-support`, which narrows the risk.)
5. **Two repositories, one behaviour** — until SDK M13 ships, encedo-hem-c-api
   still builds its own 1.2.0 hem-tool; this repository is the only source
   of hem-tool from 1.2.1 on. The SDK's README points here from 1.2.1.
   *Retired: the SDK's 1.2.1 (M13) removed its hem-tool; its README points
   here.*
6. **The SDK changes between 2.0.0-rc1 and its final 2.0.0.** The SDK's
   physical-device run (its STEP-M14-310) comes before its final tag and may
   change an error mapping, a limit or a reply shape hem-tool relies on.
   Mitigation: the pin-bump procedure (`c/docs/RELEASING.md`) runs the unit
   suite under every backend and the `live` job before any tag; the rc guard
   in `package.sh` stops a final `c-v2.0.0` on an rc SDK; a changed exit
   code or output found then is a REQ revision, not a silent fix.
   *Retired 2026-12-13: the SDK's v2.0.0 changed nothing under `src/`
   since rc1 (`include/`: one comment in `system.h`); hem-tool's unit
   suite on every backend and the replayed `live` legs are green on it.*
7. **Physical devices differ from the virtual HEM.** 2.0 is verified on
   hem-playground only. The SDK lists what is known to differ - its
   KNOWN-ISSUES "2.0.0: the attended paths were not run on a physical
   1.3.x device" (as of v2.0.0) and docs/FW-1.3.1-DIFFERENCES.md (its
   physical column filled at the SDK's STEP-M14-310): a few refusals
   answer with other HTTP codes on hardware (e.g. an HMAC verify in mode 0
   on an asymmetric key, an HPKE seal to a key that is no KEM, a login to a
   wiped device whose clock is not set), so hem-tool's exit code there
   (1 / 3 / 16) may differ from the virtual HEM's; reboots take time on
   hardware (no down gap is ever seen on the simulator); the device's own
   TLS 1.3 listener, clock drift and the USB disks are not simulated, and
   the status `storage` entries init-device's disk0 default is computed
   from were seen on the simulator only (a 14 GiB card; a misread entry
   falls back to 4 GiB, it does not fail the init). The
   attended physical run of the final gate (§7 T2) decides; a difference
   is recorded in the owning REQ.
8. **The hosted virtual HEM is shared with the SDK's suite.** Both suites
   create and sweep `EHEMTEST` keys - run concurrently, one deletes the
   other's keys; its deleted records pile up until a reclaim; it must never
   be initialised, wiped or rebooted by a hem-tool run. Mitigation:
   `./dev` refuses `disposable` and `-d` with `--virtual`; one suite at a
   time; the CI job never touches it (its own module per leg).
9. **hem-playground pin drift.** `c-live.yml` pins hem-playground at the
   commit the SDK's live job pins (`c740331` since 2026-12-13, with the
   SDK's v2.0.0; `f475f49` with v2.0.0-rc1); `./dev playground up` clones
   hem-playground at that pin (a `HEM_PLAYGROUND_SRC` checkout at another
   commit is refused unless `HEM_PLAYGROUND_ANY_COMMIT=1`). When the SDK
   moves its pin, the simulator's behaviour may change under the SDK and
   not under hem-tool, or the reverse. Mitigation: move both pins
   together, in the same step as an SDK pin bump, read the playground's
   diff, and run the `live` job on it (done 2026-12-13: f475f49 ..
   c740331 touched no simulator code; both legs green locally).
