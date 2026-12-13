---
id: REQ-PKG-001
title: C implementation — the SDK is consumed at one declared version, from source for build and tests, from the published package for the release binary
status: draft
priority: must
revision: 3   # 2026-12-13 (the SDK released v2.0.0, tag commit e7229ea; no change under its src/ since v2.0.0-rc1): the pin moves to the final - HEM_TOOL_SDK_VERSION 2.0.0, HEM_TOOL_SDK_TAG 2.0.0, c/sdk at v2.0.0; the rule is unchanged (an -rcN label stays allowed for a future SDK candidate); a rev 3 criterion records the final pin. Record only, no meaning change. Rev 2 = 2026-12-05 (T2 proposal, hem-tool 2.0.0 on SDK 2.0.0-rc1): the pin is two values - HEM_TOOL_SDK_VERSION, the SDK's API / CMake version X.Y.Z that find_package EXACT, the submodule's PROJECT_VERSION and the `sdk:` line must equal, and HEM_TOOL_SDK_TAG, the release label X.Y.Z or X.Y.Z-rcN that names the submodule tag and the package download - because an SDK release candidate builds as its final version (v2.0.0-rc1 reports 2.0.0); the submodule check moves from `git describe --exact-match` to `git tag --points-at HEAD` (an rc promoted unchanged carries two tags); the SDK's own test-support target (ehem::test-support, EHEM_BUILD_TEST_SUPPORT) replaces the hand-built support library. Meaning change -> draft. Rev 1 = 2026-10-27: drafted with the split plan; approved with it the same day (user decision: separate repository, SDK as a submodule for tests + the published static package for the release)
source: user decisions 2026-10-27 (ARCHITECTURE.md §1 items 5 and 8; the plan "Split hem-tool into its own repository", approved 2026-10-27); the SDK's hidden test seams (encedo-hem-c-api src/proto_auth.h, proto_ext.h, crypto_shim.h) exist only in a static SDK built from source; encedo-hem-c-api release v2.0.0 (2026-12-13; the package encedo-hem-2.0.0-<os>-x86_64, README.txt line 1 "Encedo HEM C SDK 2.0.0"); the SDK's static package (encedo-hem-<version>-<os>-x86_64) carries libencedo-hem.a, libcurl.a, libssl.a, libcrypto.a, headers, CMake config and .pc (REQ-BUILD-009 of the SDK at 1.2.0)
applies_to: ["c"]
depends_on: []
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#5-implementations", "ARCHITECTURE.md#1-decisions-fixed"]
---

# C implementation — SDK consumption at one declared version

The C implementation SHALL build against exactly one declared release of
the Encedo HEM C SDK, pinned in `c/cmake/sdk-version.cmake` as two values -
`HEM_TOOL_SDK_VERSION`, the SDK's API / CMake version `X.Y.Z`, and
`HEM_TOOL_SDK_TAG`, its release label `X.Y.Z` or `X.Y.Z-rcN` (an SDK
release candidate builds as its final version, so only the label tells
them apart; the configure step refuses a label that is not the version or
the version plus `-rcN`) - in two modes: **submodule** (default) — `c/sdk`
is the SDK repository at the tag `v<label>`, built from source with its
test suite, shared library and in-SDK tool off and linked statically;
**package** — `find_package(encedo-hem <version> EXACT CONFIG)` of the
SDK's installed static package `encedo-hem-<label>-<os>-x86_64`, with no
SDK source on any include path. The configure step refuses a submodule
whose `project(VERSION)` differs from the version or that does not carry
the tag `v<label>` (a submodule on no tag is warned about); the release
build (REQ-PKG-003) uses package mode against the SDK's published package
of the pinned label.

- Submodule mode builds the SDK's own test-support target
  (`ehem::test-support`, `EHEM_BUILD_TEST_SUPPORT` on; fake transport and
  the live-test guards) from the submodule, so the unit tests reach the SDK's hidden seams
  (pinned clock, PBKDF2 iteration override, poll interval, forced crypto
  mismatch) through the static link; the crypto backend defaults to
  OpenSSL (what ships) and may be switched to wolfSSL.
- Package mode builds no tests (the seams' headers are not installed).
- Bumping the pin is one edit of the two values plus moving the
  submodule to the matching tag; the version, the label, the submodule tag
  and the package the release fetches must agree (checked in CI: `git -C
  c/sdk tag --points-at HEAD` lists `v<label>` - a promoted rc carries two
  tags, which `describe --exact-match` cannot both name; package.sh checks
  the package's README.txt names the label and its CMake package version
  equals the version).

**Rationale:** the tests' value lies in the seams and the fake transport,
which the SDK deliberately keeps out of its public ABI; the shipped binary
should link exactly what the SDK released and what its consumer gate
proved. One pin keeps the two modes honest with each other.

**Acceptance criteria:**
- [x] Submodule mode: `cmake -S c -B build` with `c/sdk` at `v1.2.0`
      configures, builds `hem-tool` and the test suite; `ctest -N` lists
      no SDK test; with the submodule at another tag the configure step
      fails naming both versions. *(Local 2026-10-27: configure + build +
      21/21 unit tests, gcc and clang, OpenSSL and wolfSSL — STEP-T1-010;
      23/23 with the two added gates — STEP-T1-020/030; `ctest -N` lists
      the tool's 23 tests and no SDK test.)*
- [x] Package mode: against the unpacked `encedo-hem-1.2.0-<os>-x86_64`
      package, `-DHEM_TOOL_SDK_MODE=package` configures without `c/sdk` on
      any include path, builds `hem-tool`, and `HEM_TOOL_BUILD_TESTS` is
      forced off (STEP-T1-040). *(Local 2026-10-27, Linux: fetch-sdk.sh →
      checksum OK; package.sh configured package mode ("tests OFF" notice),
      built the one-file binary — ldd glibc only — and its `--version`
      reads `sdk:       encedo-hem 1.2.0`.)*
- [x] CI asserts pin == submodule tag == fetched package version on every
      run (STEP-T1-050). *(2026-10-27: every leg of C CI run 40529996276
      ran the "Check the SDK pin" step — `pin=1.2.0 submodule=v1.2.0`; the
      package legs and the release run 40530024709 fetched
      `encedo-hem-1.2.0-<os>-x86_64`, whose config-version package.sh
      compared with the pin.)*
- [ ] Rev 2 (SDK 2.0.0-rc1): with `HEM_TOOL_SDK_VERSION 2.0.0` /
      `HEM_TOOL_SDK_TAG 2.0.0-rc1` and `c/sdk` at `v2.0.0-rc1`, submodule
      mode configures and the unit suite passes (2026-12-05: 45/45 on gcc,
      clang, wolfSSL and ASan+UBSan); a label that is not `2.0.0` /
      `2.0.0-rcN` fails the configure step; package mode against the
      published `encedo-hem-2.0.0-rc1-linux-x86_64` builds and its
      `--version` reads `sdk:       encedo-hem 2.0.0` (2026-12-05, local
      package.sh run - scratchpad port notes); the CI pin step reports
      `pin=2.0.0 label=2.0.0-rc1` on every leg of the first push (run id
      recorded then).
- [ ] Rev 3 (SDK 2.0.0 final): with `HEM_TOOL_SDK_VERSION 2.0.0` /
      `HEM_TOOL_SDK_TAG 2.0.0` and `c/sdk` at `v2.0.0` (e7229ea), a fresh
      submodule-mode configure passes the tag check without a warning and
      the unit suite passes (2026-12-13: 45/45 on gcc, clang, wolfSSL and
      ASan+UBSan); package mode against the published
      `encedo-hem-2.0.0-linux-x86_64` (fetch-sdk.sh: checksum OK, README.txt
      names `2.0.0`) builds and its `--version` reads
      `sdk:       encedo-hem 2.0.0` (2026-12-13, local package.sh run with
      `RELEASE_TAG=c-v2.0.0-rc2`); the CI pin step reports
      `pin=2.0.0 label=2.0.0` on every leg of the first push (run id
      recorded then).
