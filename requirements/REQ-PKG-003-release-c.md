---
id: REQ-PKG-003
title: C implementation - release matrix: one-file hem-tool per OS, built against the checksum-verified SDK package of the pinned release label, tagged c-v<version>; an rc proven on the virtual HEM, a final release on a final SDK and real hardware
status: draft
priority: must
revision: 6   # 2026-12-13 (the SDK released v2.0.0; the pin moved to it, REQ-PKG-001 rev 3): the pin's example label is the final `2.0.0` (an rc label stays allowed for an rc tag); the final gate's "an rc built on that pin" is the user's answer of 2026-12-05 (T2 decision 53, the default kept) - for 2.0.0 that is c-v2.0.0-rc2 - no longer a proposal; the fetch-sdk.sh / package.sh criteria are restated for the current pin (the fetch-sdk run against the pinned label; the package.sh check by RELEASE_TAG, the variable package.sh reads - rev 4-5 said GITHUB_REF - with README.txt naming the SDK label and the firmware line; the rc1 wording kept as history) and record the run against the final 2.0.0 package and the guard checked on every label / tag pair. No meaning change. Rev 5 = 2026-12-05 (user decision "Make release wait"): the release / pre-release is published only after the live job (REQ-PKG-005 rev 4: the reusable c-live.yml, called by c-release.yml on the tag) passed on both policy legs on that same tag - the release job needs [linux, windows, live]; a failing live leg publishes nothing and the fix is the next rc (no withdrawal of a published pre-release); the workflow's permission is contents: read, contents: write the release job's alone. Rev 4 = 2026-12-05: hem-tool 2.0.0 on SDK 2.0.0-rc1 - the SDK pin split into the API version (2.0.0, what CMake and ehem_version() report) and the release label (2.0.0-rc1, what the tag, the asset and the package README name); a final c-v tag refuses an SDK label with -rc; the archive's README.txt names the SDK label; the release gate in two tiers (an rc: the CI live job of REQ-PKG-005 green on the virtual HEM; the final: the SDK's final release pinned and an attended run on a firmware 1.3.x device); 1.3.0 stays the release for firmware 1.2.x. Meaning change -> draft, section 6.2 impact to run before approval. Rev 3 = 2026-10-28 (hem-tool 1.3.0 released, record only). Rev 2 = 2026-10-27 (STEP-T1-070, the T1 gate, record only). Rev 1 = 2026-10-27 drafted and approved with the split plan
source: user decisions 2026-10-27 (ARCHITECTURE.md section 1 items 1, 3, 4, 5); user answer 2026-12-05 on workplan/T2-proposal/DECISIONS-TO-CONFIRM.md item 53 (an rc on the final SDK before c-v2.0.0: the default stays); encedo-hem-c-api release v2.0.0 (2026-12-13, the asset label 2.0.0); user decision 2026-12-05 (decision 1: "hem-tool 2.0.0; tags c-v2.0.0-rcN built on the SDK rc and verified on the virtual HEM; the final c-v2.0.0 only after the SDK's final 2.0.0 and a run on a real 1.3.x device; hem-tool 1.3.0 stays the release for firmware 1.2.2"); user decision 2026-12-05 "Make release wait" (no release unless the live job passed on the same tag); encedo-hem-c-api v2.0.0-rc1 release (the asset label 2.0.0-rc1; project VERSION, encedo-hem-config-version.cmake PACKAGE_VERSION, encedo-hem.pc and ehem_version() all 2.0.0; find_package(encedo-hem 2.0.0-rc1 EXACT) is a CMake error - checked 2026-12-05 with a scratch project), docs/RELEASING.md there ("Final release - the physical validation is done"), KNOWN-ISSUES.md 2.0.0-rc ("verified on the virtual HEM only"); encedo-hem-c-api scripts/release/package-static.sh at v1.2.0 and REQ-BUILD-009 there (the one-file asserts); encedo-hem-c-api REQ-TOOL-026 (superseded by this REQ)
applies_to: ["c"]
depends_on: ["REQ-PKG-001", "REQ-PKG-005", "REQ-TOOL-025", "REQ-TOOL-031"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#5-implementations", "ARCHITECTURE.md#1-decisions-fixed"]
---

# C implementation - release matrix

A `c-v<version>` or `c-v<version>-rc<N>` annotated tag SHALL publish a
GitHub release (pre-release for `-rc`) holding, for Linux x86_64 and
Windows x86_64, the one-file `hem-tool-<label>-<os>-x86_64.{tar.gz|zip}`
built in package mode against the SDK's `encedo-hem-<sdk-label>-<os>-x86_64`
package downloaded from the SDK's release `v<sdk-label>` and verified
against its `SHA256SUMS`, plus one `SHA256SUMS` over the archives - a
final (non-`-rc`) tag only against an SDK label without `-rc`, and any
tag only after the live job (REQ-PKG-005) passed on both policy legs on
that same tag.

- **The release waits for the live job:** `c-release.yml` calls the
  reusable live workflow (`c-live.yml`) on `c-v*` tags and its `release`
  job has `needs: [linux, windows, live]`: when a live leg fails (or is
  cancelled) nothing is published - no release, no pre-release, no asset.
  The workflow's permission is `contents: read`; `contents: write` is
  declared on the release job only.

- **The pin** (`c/cmake/sdk-version.cmake`) holds two values: the SDK's
  API version (`2.0.0` - what `find_package(encedo-hem <version> EXACT)`,
  the submodule's `PROJECT_VERSION` and `ehem_version()` report, so what
  the `--version` assert checks) and its release label (`2.0.0`, or
  `2.0.0-rc1` on an SDK rc - the submodule's tag `v<label>`, the fetched
  asset, the README). The
  label equals the version or is the version plus `-rc<N>`; anything else
  fails the configure.
- **The rc guard:** for a final tag the job fails before building when the
  SDK label contains `-rc` (the CMake package and `ehem_version()` of
  2.0.0-rc1 both say `2.0.0`, so only the label tells them apart). An rc
  tag and a non-tag run may use an rc SDK.
- `<version>` is `project(VERSION)` of `c/CMakeLists.txt`; the tag must
  match it (`c-v<version>` or `c-v<version>-rc<N>`), else the job fails
  before building; `<label>` is the tag minus `c-v`, or
  `<version>+g<sha>` for a non-tag run.
- The archive holds exactly one `hem-tool[.exe]`, a `README.txt` naming
  the versions (tool, the SDK **label**, OpenSSL, libcurl) and the
  firmware it supports ("firmware 1.3.0 or later; firmware 1.2.x: use
  hem-tool 1.3.0", REQ-TOOL-031), and `LICENSES/` (the tool's MIT licence,
  the SDK's, curl's, OpenSSL's, cJSON's, the BIP39 word list's,
  qrcodegen's).
- The job asserts before packaging: Linux - `ldd` names glibc-family
  libraries only, no RUNPATH; Windows - system DLLs and the UCRT only; no
  wolfSSL symbol or string in the binary; `--version` prints exactly
  `hem-tool <version>`, `sdk:       encedo-hem <sdk-version>`, the OpenSSL
  and libcurl lines with `static`; `status` against a closed port exits 1;
  with a null-provider `OPENSSL_CONF` the binary exits 12 on Linux and 1
  on Windows.
- **Release gate, two tiers** (process, recorded in the release step):
  - an **rc** tag is tagged only after the CI live job (REQ-PKG-005) is
    green on both policy legs for the tagged commit (a C CI dispatch);
    the live job runs again on the tag, in the release run, and the
    pre-release is published only after it passed (if it fails there,
    nothing is published and the fix is the next rc); then the published
    Linux binary is smoke-tested against a virtual HEM (the Windows
    binary: the release job's asserts; a hand run is not a gate
    condition);
  - the **final** tag needs the SDK's final release pinned (label without
    `-rc`), the live job green on it (a dispatch before the tag; the tag's
    own release run repeats it and publishes only after it passed), an rc built on that pin (the pin move
    changes the binary; the user's decision of 2026-12-05 - for 2.0.0,
    `c-v2.0.0-rc2`), and
    an attended run on a physical
    device on firmware 1.3.x recorded in the owning REQs (the commands the
    virtual HEM cannot run: `cert-install`, `tls-recover`, `recovery`'s
    certificate legs, `ext pair`, `--mobile`, `init-wizard`).
- **Support line:** hem-tool 1.3.0 stays the release for firmware 1.2.x;
  2.x supports firmware 1.3.0 and later (REQ-TOOL-031).
- Versioning: a bug fix is a patch, a new command or flag a minor, a
  changed exit code or a removed flag a major; moving the SDK pin to a new
  SDK major is a major of hem-tool.

**Rationale:** the user's decisions of 2026-10-27 (one asset per OS,
built against what the SDK actually released) and of 2026-12-05 (2.0.0
on the SDK rc, proven on the virtual HEM; final only on the SDK's final
and real hardware; "Make release wait": a release whose own tag failed
the live suite is never published, so there is nothing to withdraw). SDK 2.0.0-rc1 reports `2.0.0` everywhere but in its
label, so one pin string can no longer serve every role, and without the
guard a final `c-v2.0.0` could ship on an SDK release candidate unnoticed.
The two-tier gate mirrors the SDK's own: the virtual HEM proves the
protocol, but only a physical device proves the cloud certificate, the
phone and the USB-attached behaviour.

**Acceptance criteria:**
- [ ] `fetch-sdk.sh` reads the label from the pin, downloads
      `encedo-hem-<label>-<os>-x86_64` and `SHA256SUMS` from release
      `v<label>`, verifies, unpacks; a local run against the pinned label
      (`2.0.0`) recorded here. (Rev 4-5 asked for a run against
      `2.0.0-rc1`, the pin of then; history only.) *(2026-12-13, the final pin: a local run read the
      label `2.0.0`, fetched `encedo-hem-2.0.0-linux-x86_64.tar.gz` and
      `SHA256SUMS` from release `v2.0.0`, checksum OK, unpacked; line 1 of
      its README.txt: "Encedo HEM C SDK 2.0.0 (linux, x86_64) - the static
      library".)*
- [ ] `package.sh` (it reads `RELEASE_TAG`, which c-release.yml sets from
      the tag): `RELEASE_TAG=c-v2.0.0` with an `-rc` SDK label fails
      before building with a message naming the rc SDK; on the pinned
      label `2.0.0`, `RELEASE_TAG=c-v2.0.0-rc<N>` builds; `--version`
      line 2 is `sdk:       encedo-hem 2.0.0`; README.txt names the SDK
      label (`2.0.0`) and the firmware line; every one-file assert above
      passes on Linux (local) and both platforms (CI); recorded here.
      (Rev 4-5 stated this for the rc1 pin - `c-v2.0.0` on `2.0.0-rc1`
      refused, `c-v2.0.0-rc1` building, README.txt naming `2.0.0-rc1`;
      history only.) *(2026-12-13, the final
      pin `2.0.0`: with `RELEASE_TAG=c-v2.0.0-rc2` package.sh built, ldd
      glibc only, no wolfSSL, `--version` `hem-tool 2.0.0` /
      `sdk:       encedo-hem 2.0.0` / OpenSSL 3.5.9 and libcurl 8.10.1
      `static`, the closed-port `status` exit 1, the null-provider
      `OPENSSL_CONF` exit 12, packaged and smoke-tested; the archive's
      README.txt says "Built on the Encedo HEM C SDK 2.0.0" and "Devices:
      HEM firmware 1.3.x ... for firmware 1.2.x use hem-tool 1.3.0". The guard, on a
      scratch copy of package.sh with the label varied: `c-v2.0.0` on
      `2.0.0-rc1` / `2.0.0-rc2` fails "cannot ship on the SDK release
      candidate"; `c-v2.0.0` on `2.0.0` passes the guard; `2.0.1` fails
      "is not 2.0.0 or 2.0.0-rcN"; an rc label against the final package
      fails the README.txt check. Linux; Windows in CI.)*
- [ ] A pin whose label is neither the version nor version + `-rc<N>`
      fails the configure (offline check).
- [x] The release waits for the live job (offline check `ci_workflow`,
      c/tests/unit/check_ci_workflow.cmake, REQ-PKG-005 rev 4):
      c-release.yml calls c-live.yml on `c-v*` tags, `release` needs
      `[linux, windows, live]`, the workflow reads contents and only the
      release job writes; the gate fails on a copy without `live` in
      `needs`, with the write permission at the workflow level or on the
      live caller, with the live caller's `if:` widened, with a
      job-level `if:` or a `continue-on-error` in c-live.yml (a skipped
      or tolerated red leg would let the release run), or with a second
      job calling c-live.yml.
      *(2026-12-05)*
- [ ] rc gate: the user's annotated `c-v2.0.0-rc1` - the live job green
      on the tagged commit (run id), the pre-release with 3 assets (run
      id, release id), the Linux asset smoke-tested against a virtual HEM
      (`status` shows `-sim`, `keys list`, `random 32`); recorded here.
      (rc1 ran before the release waited: its live job ran in C CI on the
      tag, beside the release run.)
- [ ] The first tag after rev 5 (the next rc): the release run shows
      `live` (both legs) green before `release` starts (run id).
- [ ] Final gate: the pin moved to the SDK's final 2.0.0 (done
      2026-12-13, REQ-PKG-001 rev 3); a dispatched
      live run green on it (run id); `c-v2.0.0-rc2` on that pin (the
      user's decision of 2026-12-05); the attended
      firmware 1.3.x run recorded in the owning REQs; the user's
      `c-v2.0.0` publishes the release (run id, release id); recorded
      here.
- [x] (rev 1-3 record) hem-tool 1.3.0 on SDK 1.2.0: c-v1.3.0-rc1 run
      40549324183 -> pre-release 425769575; c-v1.3.0 run 40726685046 ->
      release 426920956, 3 assets; the attended Linux / Windows runs of
      2026-10-27 / 28 (details in rev 3 of this file).
