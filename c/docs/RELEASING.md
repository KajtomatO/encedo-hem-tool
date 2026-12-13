# Releasing the C hem-tool

One asset per platform — the one-file `hem-tool-<version>-<os>-x86_64`
(`.tar.gz` on Linux, `.zip` on Windows; OpenSSL and libcurl linked in) —
plus `SHA256SUMS`, published by `.github/workflows/c-release.yml` from an
annotated `c-v<version>` tag (REQ-PKG-003). The binary is built in
**package mode** against the SDK's released static package of the pinned
SDK **release label**, never against the submodule.

hem-tool 2.x supports devices on firmware 1.3.x; hem-tool 1.3.0 stays the
release for firmware 1.2.2 (no maintenance branch). A 2.0 release
candidate may be proven on the virtual HEM only; the final release needs
the SDK's final release and a physical device (user decision 2026-12-05;
"Release gate" below).

**State (2026-12-13):** the pin is the SDK's final **2.0.0**
(`HEM_TOOL_SDK_VERSION 2.0.0`, `HEM_TOOL_SDK_TAG 2.0.0`, `c/sdk` at
`v2.0.0`), and the live job's hem-playground pin is `c740331`, the commit
the SDK's v2.0.0 live job pins. `c-v2.0.0-rc1` was built on the SDK's
`2.0.0-rc1`; the next candidate, `c-v2.0.0-rc2`, is the rc on the final
SDK pin that the final `c-v2.0.0` needs ("Release gate").

## What the workflow does

| Trigger | Result |
|---|---|
| push to `main`, `workflow_dispatch` | both platforms built and packaged; the archives are **workflow artifacts** labelled `<version>+g<sha>`. No release. |
| annotated tag `c-v<version>` | the same, plus the **`live` job** on the tag (both policy legs); then - only when both platforms and both live legs passed - a **GitHub Release** with the two archives + `SHA256SUMS`; the release text = the tag message + the checksums. |
| annotated tag `c-v<version>-rc<N>` | the same, as a **pre-release**. |

The `live` job is the reusable workflow `.github/workflows/c-live.yml`
(REQ-PKG-005, draft): `c-release.yml` calls it on `c-v*` tags and its
`release` job needs `[linux, windows, live]`; C CI calls it on a dispatch
only, so a tag runs it once. A failing (or cancelled) live leg means no
release and no pre-release - no asset is published.

Per platform (`ubuntu-22.04`, `windows-latest` MSYS2 UCRT64):
`scripts/release/fetch-sdk.sh <os> deps-sdk` downloads
`encedo-hem-<sdk-label>-<os>-x86_64.{tar.gz|zip}` and `SHA256SUMS` from
the SDK's release `v<sdk-label>` (the label from the pin), verifies and
unpacks; `scripts/release/package.sh deps-sdk <os> dist` configures
`-DHEM_TOOL_SDK_MODE=package`, builds Release, asserts, and writes the
archive and `SHA256SUMS`. No dependency
prefix is built — the SDK package carries `libcurl.a`, `libssl.a`,
`libcrypto.a` and the headers. The release job merges the two `SHA256SUMS`,
checks every file and that no name appears twice. It is the only job with
`contents: write`; the rest of the workflow reads.

## Rules the workflow enforces

- **The tag must match the project version** — `project(hem-tool VERSION
  x.y.z)` in `CMakeLists.txt`; `package.sh` accepts only `c-v<version>` or
  `c-v<version>-rc<N>` (N ≥ 1). Anything else fails before the build.
- **The tag must be annotated** (`git tag -a`). Its message is the release
  text (Markdown; the workflow appends the checksums).
- **The SDK pin agrees** — `cmake/sdk-version.cmake` holds the SDK's
  version (`HEM_TOOL_SDK_VERSION`, e.g. `2.0.0`) and its release label
  (`HEM_TOOL_SDK_TAG`, e.g. `2.0.0`, or `2.0.0-rc1` for an SDK rc; the
  version or the version plus `-rcN`). The submodule's commit carries the tag `v<label>` (checked by
  the configure and in every CI leg); the fetched package is the label's -
  line 1 of its `README.txt` names it - and its CMake version is the
  pinned version. An SDK rc builds as its final version, so only the label
  tells an rc package from the final one.
- **No final release on an SDK rc** — for a final tag `c-v<version>`,
  `package.sh` fails before building when the pin's label carries `-rc`
  ("pin the final SDK first"). An rc tag and a non-tag run may use an rc
  SDK.
- **Asserts** before packaging: Linux `ldd` = glibc-family only, no RUNPATH;
  Windows = system DLLs + UCRT only; no wolfSSL symbol or string;
  `--version` prints exactly `hem-tool <version>`, `sdk:       encedo-hem
  <sdk-version>`, the OpenSSL and libcurl lines with `static`; the archive
  holds exactly one `hem-tool[.exe]`; `status` against a closed port exits
  1; a null-provider `OPENSSL_CONF` exits 12 on Linux and 1 on Windows.
- **Checksums are verified** in the publishing job.
- **No release without a green `live` job on the tag** - the publishing
  job needs both live legs (REQ-PKG-003, REQ-PKG-005).
- **Every file the workflow calls must be committed** in the tagged commit.

## Version number

`project(VERSION)` in `CMakeLists.txt` is the only definition; `--version`,
the help header and the asset names derive from it. A bug fix is a patch, a
new command or flag a minor, a changed exit code or a removed flag a major
(2.0.0: exit codes 15 / 16 and the removed `--passphrase`,
`--master-words`, `--master-secret-hex`). The SDK version is independent:
bumping the pin alone is a patch unless the SDK change is visible in the
tool; moving to a new SDK major is a major of hem-tool.

## Bumping the SDK pin

1. Edit `cmake/sdk-version.cmake`: `HEM_TOOL_SDK_VERSION` (the SDK's
   `project(VERSION)`, e.g. `2.0.0`) and `HEM_TOOL_SDK_TAG` (the release
   label, e.g. `2.0.0`, or `2.0.0-rc1` for an SDK rc).
2. `git -C sdk fetch --tags && git -C sdk checkout v<label>`; commit both.
3. `./dev ci`, `./dev test unit --wolfssl` and `./dev test unit --asan`
   (the test support - `ehem::test-support`, the fake transport and the
   seams - comes from the submodule; a renamed seam or a changed reply
   shape shows up here).
4. `scripts/release/fetch-sdk.sh linux deps-sdk &&
   scripts/release/package.sh deps-sdk linux dist` — the package-mode build
   and its asserts against the real package.
5. If the SDK's CI `live` job moved its hem-playground pin, move the
   `ref:` of the `live` job in `.github/workflows/c-live.yml` to the same
   commit (`./dev playground up` reads it from there and clones
   hem-playground at it); then
   `./dev playground up --policy none && ./dev test it --playground &&
   ./dev test disposable --playground && ./dev playground down`. Before
   moving it, read what changed in hem-playground between the two commits
   (`git log`, and `git diff` of `server/` - the simulated device): the
   move f475f49 -> c740331 with the SDK's v2.0.0 (2026-12-13) changed the
   Manager's web UI, the playground page's CSS and an optional
   Manager-commit build argument (no-op when unset) only - nothing under
   `server/sim/`, the firmware string still `v1.3.1-sim`.
6. Push; the package-mode CI legs repeat step 4 on both platforms. Then
   dispatch the `live` job (next section) on the branch.

## Release gate (2.0: two tiers)

**The `live` job** (`.github/workflows/c-live.yml`, REQ-PKG-005, draft) is
the rc's proof on the virtual HEM: two legs (device policy none / all
three), each on a fresh hem-playground module the job starts and
initialises with the hem-tool it built, `integration` then `disposable`; a
skipped test fails it. It is a reusable workflow with two callers: C CI on
a dispatch (before you tag) and C release on the `c-v*` tag push (the
release waits for it). Dispatch it on a branch:

```sh
gh workflow run c-ci.yml --ref development      # or Actions -> C CI -> Run workflow
gh run list --workflow c-ci.yml --limit 3       # wait for both live legs: green
```

The legs upload their ctest logs only (after a leak check for the
passphrase and the master secret); the job summary names the playground
commit, the image digests and the step timings. Budget: 45 min a leg;
estimated 6-8 min (a local replay of both legs took about 3.5 min each,
2026-12-05; a runner adds the dependency install, a cold build and the
image pulls).

- **An rc** (`c-v<version>-rcN`) may be built on an SDK rc and proven on
  the virtual HEM only: tag it only when CI is green on the commit (unit
  and package legs) and a dispatched `live` run is green on both legs; the
  tag runs `live` again; then smoke-test the published Linux asset against
  a virtual HEM (step 1 below; the Windows asset is covered by the release
  job's asserts, a hand run is welcome but not a gate condition).
  C release runs `live` on the tag and publishes the pre-release only
  after both legs passed. If it fails on the tag, nothing is published:
  fix on `development` and tag the next rc (delete the failed tag if you
  wish; it has no release).
- **The final** (`c-v<version>`) needs, in this order: the SDK's final
  release published and pinned (label without `-rc`; "Bumping the SDK
  pin"); CI and the `live` job green on it; an rc built on that pin (the
  pin move changes the shipped binary - the user's decision of 2026-12-05,
  T2 decision 53: for 2.0.0 that is `c-v2.0.0-rc2`); an attended run on a physical
  device on firmware 1.3.x (checklist in step 2 below) recorded in the
  owning REQs; then the merge to `main` and the tag.

## Where to tag

Release candidates are tagged on `development` (the branch CI runs on);
the final tag goes on `main` after the merge. Never move or reuse a
published tag.

## Procedure

### 1. Release candidate

```sh
git switch development && git pull
git status                      # clean
gh workflow run c-ci.yml --ref development     # the live job on the commit; wait: green
git tag -a c-v2.0.0-rc2 -m "hem-tool 2.0.0-rc2 - <what this candidate is for>"
git push origin c-v2.0.0-rc2
```

Wait for the runs (Actions -> c-release, with its `live` legs - the
publish starts only after them; and C CI on the tag, its `live` job
skipped there; the `c-v1.3.0-rc1` release run of 2026-10-27 took 2:37 end
to end - Linux 0:30, Windows 2:18, publish 0:12; the final `c-v1.3.0` run
of 2026-10-28 2:48, both before the live job existed - add the `live`
legs; C CI on the tag 2-6 minutes depending on the wolfSSL leg's cache),
then check the pre-release: two archives + `SHA256SUMS`. A red `live` leg
in the release run means there is no pre-release: fix and tag the next
rc. Test as a user
would - for a 2.0 rc the Linux asset is the gate, the Windows one when a
Windows machine is at hand:

1. Download the archive for your platform and `SHA256SUMS`; verify
   (`sha256sum -c SHA256SUMS --ignore-missing`, or `CertUtil -hashfile`).
2. Unpack alone into an empty directory. `hem-tool --version` must show the
   tool version, the SDK version (`sdk:       encedo-hem 2.0.0` also for an
   SDK rc - the archive's `README.txt` names the label) and `static` on both
   library lines.
3. A 2.0 rc against a virtual HEM: `hem-tool status` (the firmware line
   ends in `-sim`), `keys list`, `random 32` - the hosted module (system
   trust) or a local one (`--cacert` with its Caddy root, `c/dev
   playground up`); then whatever the milestone needs. A 1.x release
   against the physical device with system trust (no `--cacert` /
   `--insecure`), `ext list`, a pairing, the wizard on a spare unit.

A broken candidate is fixed on `development` and replaced by the next rc
number; delete the bad pre-release in the GitHub UI (if one was published -
a red `live` leg publishes none) and its tag if you want
(`git push --delete origin c-v2.0.0-rc2 && git tag -d c-v2.0.0-rc2`).

### 2. Final release

Before tagging:

- the milestone gate has passed (ARCHITECTURE.md §7) and an rc of the same
  code was tested - **2.0:** the same code includes the SDK pin, so the
  final 2.0.0 needs an rc built on the final SDK (the user's decision of
  2026-12-05: `c-v2.0.0-rc2`, on the SDK 2.0.0 pinned 2026-12-13);
- **2.0:** the SDK's final release is pinned - `HEM_TOOL_SDK_TAG` without
  `-rc` (else `package.sh` refuses the tag), the submodule at that tag
  (done 2026-12-13: `2.0.0`, `v2.0.0`) - and CI plus a dispatched `live`
  run are green on it;
- **2.0:** the attended run on a physical device on firmware 1.3.x is
  recorded in the owning REQs: `status`, `checkin`, `keys list`, a
  `sign` / `verify`, `cert-install` and `tls-recover` succeeding,
  `recovery`, `ext pair` / `ext login` / `--mobile` with the phone,
  `init-wizard` (on a wiped unit), `./dev test physical`; exit 15 against
  a firmware 1.2.x device if one is at hand - upgrading a device from
  1.2.2 wipes it (KNOWN-ISSUES.md);
- `CMakeLists.txt` carries the version; the user-facing docs describe it —
  the root `README.md` (the status and the implementations table: version,
  date, firmware; Download), `c/README.md`, `KNOWN-ISSUES.md` (the
  virtual-HEM-only entry closed or updated); CI is green.

The release text is written last, from the README and the milestone
entry; keep it Markdown.

```sh
# merge development -> main (pull request), then:
git switch main && git pull
git tag -a c-v2.0.0 --cleanup=whitespace -F release-notes-c-2.0.0.md
git push origin c-v2.0.0
```

Keep `--cleanup=whitespace`: without it git drops every line starting with
`#`, and the Markdown headings vanish from the release text. Then check the
run (its `live` legs green, then the publish) and the release, and
smoke-test the published assets once more.
