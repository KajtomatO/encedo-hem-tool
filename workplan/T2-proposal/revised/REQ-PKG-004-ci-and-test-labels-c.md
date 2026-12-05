---
id: REQ-PKG-004
title: C implementation - CI legs and test labels mirrored from the SDK: both platforms, both SDK backends, submodule and package modes; unit / integration / disruptive / disposable / physical gating, the live labels run by the live job
status: draft
priority: should
revision: 3   # 2026-12-05 (round 3, as built): five labels; the live job (REQ-PKG-005) runs `integration`, then `disposable` - `disruptive` (now empty: its one test moved to `physical`) never runs in CI; `ci_workflow` is the offline check; c/dev refuses `test disposable` against a non-loopback URL. Rev 2 = 2026-12-05: the live labels move into CI (the live job), the disposable label and its guard, `physical` for cert-install. Rev 1 = 2026-10-27 drafted and approved with the split plan. Meaning change -> draft; section 6.2 impact before approval (ARCHITECTURE.md section 4 "Attended, never in CI" and section 5 "c/tests/disruptive" change with it)
source: encedo-hem-c-api ARCHITECTURE.md section 9 and .github/workflows/ci.yml at 1.2.0 (the legs); REQ-TEST-002/003/005/007 there; user decisions 2026-10-27 (ARCHITECTURE.md sections 4, 5.1); user decision 2026-12-05 (decision 2: "a CI live job mirroring the SDK's"); encedo-hem-c-api 2.0.0-rc1 REQ-BUILD-012 rev 5, REQ-TEST-010 rev 3 (tests/support/disposable_env.h, the guard hem-tool's disposable tests call), REQ-TEST-007 rev 3, tests/support/integration_env.h (the REQ-TEST-008 firmware gate)
applies_to: ["c"]
depends_on: ["REQ-PKG-001", "REQ-PKG-005"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#4-testing-policy", "ARCHITECTURE.md#5-implementations"]
---

# C implementation - CI legs and test labels

The C implementation's test suite SHALL keep five CTest labels with this
gating, every live test exiting 77 (CTest "Skipped", `SKIP_RETURN_CODE`)
with its reason when its gate is closed and running `RUN_SERIAL` with the
`EHEMTEST` label prefix and its cleanup:

| label | where | gate (in addition to the SDK's firmware gate) | in CI |
|---|---|---|---|
| `unit` | `c/tests/unit` | none - offline | every push, every leg |
| `integration` | `c/tests/integration` | `EHEM_TEST_URL` + `EHEM_TEST_PASSPHRASE` | the live job, first |
| `disruptive` | `c/tests/disruptive` (none at rev 3) | + `EHEM_ALLOW_DISRUPTIVE=1` | never |
| `disposable` | `c/tests/disposable` | + the SDK's REQ-TEST-010 guard (`ehem_require_disposable`: `EHEM_TEST_DISPOSABLE` exactly `1`, a loopback host by libcurl's parser, no proxy applying, a `-sim` firmware) | the live job, last |
| `physical` | `c/tests/physical` | + `EHEM_ALLOW_DISRUPTIVE=1`; skips on a `-sim` firmware | never |

`c-ci.yml` runs the unit suite on every push on Linux (gcc, clang, the
wolfSSL SDK backend) and Windows (MSYS2 UCRT64) in submodule mode, plus
one package-mode build per platform against the SDK's published package
of the pinned label; the live labels run only in the `live` job of
REQ-PKG-005.

- **Unit legs** unchanged from rev 1: `submodules: true`, path filters on
  `c/**`, `requirements/**`, `conformance/**` and the workflow files (a
  tag push is not path-filtered); package-mode smoke and link checks.
- **Live labels in the live tests:** the tests drive hem-tool-core in
  process (`hem_*_run` with memory streams), assert the device-policy
  dependent outcome (read with `config`) instead of skipping - a skip in
  the live job is a failure - and print no secret.
- **Outside CI:** `./dev test it|disposable --playground` against a local
  module `./dev playground up [--policy LIST]` starts the CI way;
  `./dev test disposable` is refused before anything is built when
  `EHEM_TEST_URL` is not a loopback URL; `./dev test physical` is the
  attended run on the user's device.
- **Offline check** `ci_workflow` (unit label): the live variables
  (`EHEM_TEST_URL`, `EHEM_ALLOW_DISRUPTIVE`, `EHEM_TEST_DISPOSABLE`) only
  in the live job, which runs `-L integration` before `-L disposable`;
  no `-L disruptive` / `-L physical` anywhere.
- No test under `c/tests` includes a crypto backend header (gate
  `tests_backend_free`); the suite passes unchanged under both SDK
  backends.

**Rationale:** the SDK starts a fresh virtual HEM per CI job and the user
decided (2026-12-05) hem-tool mirrors it. The disposable label and its
guard keep reboot / reclaim / wipe / init confined to a module the run
created. `disruptive` stays defined (the class exists: a test that
changes a module its operator owns) but no hem-tool test needs it now;
the SDK's live job runs it, hem-tool's does not - nothing would run.
cert-install needs a certificate only the real cloud delivers, so it is
`physical`.

**Acceptance criteria:**
- [x] `ctest -N -L unit|integration|disruptive|disposable|physical` ->
      45 / 10 / 0 / 4 / 1 (2026-12-05); without `EHEM_TEST_URL` all 15
      live tests Skipped; with a non-loopback URL and
      `EHEM_TEST_DISPOSABLE=1` the disposable tests skip ("not a
      loopback host"); `test_cert_install_live` skips (77) on the
      playground (`-sim`).
- [x] `ci_workflow` green; it fails on a copy with `-L physical`, a
      branch `ref:` or `fail-fast: true` (2026-12-05).
- [ ] `c-ci.yml` on the user's next push: every unit and package leg
      green on SDK 2.0.0-rc1, `live` skipped (run id recorded).
- [x] (rev 1 record) run 40529996276 - 6/6 legs (2026-10-27).
