---
id: REQ-PKG-005
title: C implementation - the live CI job: a fresh virtual HEM per policy leg, initialised by hem-tool itself, the integration then disposable labels, on dispatch and c-v tags
status: draft
priority: must
revision: 3   # 2026-12-05 (round 3, as built): `integration` then `disposable` - no `disruptive` step (the label is empty, REQ-PKG-004 rev 3); the master secret through --master-file (a 0600 file) instead of EHEM_MASTER_SECRET_HEX; no separate `checkin` (init-device checks in itself); the hem-tool status `inited: no` precheck; the offline check landed; local replay done. Rev 2 = 2026-12-05 (second set of user decisions, (b)): the workflow-check criterion names the three flags removed in 2.0.0. Rev 1 = 2026-12-05: drafted for hem-tool 2.0.0 from the user decision of 2026-12-05 (a CI live job mirroring the SDK's) and the critique of the 2026-12-05 design drafts (sections 1 and 9); the shape of the SDK's REQ-BUILD-012 rev 5 with hem-tool's differences
source: user decision 2026-12-05 (decision 2: "a CI live job mirroring the SDK's"; decision 1: an rc is verified on the virtual HEM); encedo-hem-c-api 2.0.0-rc1 REQ-BUILD-012 rev 5 and .github/workflows/ci.yml job `live` (dispatch and v* tags; matrix policy 0x0 / 0x7, fail-fast false; hem-playground at f475f49f0d85c915977a7e0544720f994b75ea17 without persisted credentials; a generated .env and a self-signed P-256 attestation pair; Compose ports on 127.0.0.1 only; EHEM_TEST_URL=https://test.localhost and Caddy's local root as EHEM_TEST_CACERT; integration, then disruptive, then disposable; a skipped test fails the step; a passphrase leak check before the ctest logs are uploaded; the image digests in the job summary; the event-scoped concurrency group), REQ-TEST-010 rev 3 (the disposable guard), the EHEM_TEST_KDF_ITERS seam (test-only; the module stores the key its init derived); hem-playground facts (no RTC until a check-in through api.encedo.com; no down gap at a restart)
applies_to: ["c"]
depends_on: ["REQ-PKG-004", "REQ-TOOL-014", "REQ-TOOL-021", "REQ-TOOL-022", "REQ-TOOL-034"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#4-testing-policy", "ARCHITECTURE.md#5-implementations"]
---

# C implementation - the live CI job

On `workflow_dispatch` and on pushes of `c-v*` tags only, `c-ci.yml`
SHALL run a job `live` on Linux once per device policy set - none and
all three policies (the SDK's 0x0 / 0x7 legs) - each leg starting a
fresh hem-playground module at the SDK's pinned commit, initialising it
with the hem-tool binary it built (`init-device --policy` of the leg, a
generated passphrase and master secret, no repository secret, the
default key-derivation count) and running the `integration`, then the
`disposable` label against it, uploading only the ctest logs after
checking that they carry neither the passphrase nor the master secret.

- **Placement and trigger:** a job in `c-ci.yml` with `if:
  github.event_name == 'workflow_dispatch' || startsWith(github.ref,
  'refs/tags/c-v')`; every other push and every pull request shows it
  skipped. The workflow-level concurrency group is
  `c-ci-${{ github.event_name }}-${{ github.ref }}`, so a push does not
  cancel a dispatched live run.
- **The leg:** `ubuntu-latest`, matrix `policy: 'none'` and
  `'raw_ecdh_enabled,pubkey_in_search,pubkey_in_list'` (the names
  `--policy` takes, REQ-TOOL-034), `fail-fast: false`, 45 min,
  `permissions: contents: read`, no `secrets.` reference; hem-tool built
  in submodule mode with gcc and OpenSSL (what ships), tests on.
- **The module:** as the SDK's job - hem-playground at the full 40-hex
  commit the SDK's live job pins (f475f49f0d85c915977a7e0544720f994b75ea17;
  never a branch), `persist-credentials: false`, its `manager` submodule
  over HTTPS, `.env` generated in the job (session secret, data key, a
  self-signed P-256 attestation pair), the loopback-only Compose check,
  `EHEM_TEST_URL` / `EHEM_URL` `https://test.localhost`, Caddy's local
  root as `EHEM_TEST_CACERT`, `EHEM_TEST_PACE_MS=0`, one attempt per test;
  the commit, image digests, the app's openssl package and the step
  timings in the job summary; `compose down -v` in an `always()` step.
  `./dev playground` reads the pin from this file.
- **Never a reduced KDF count:** `EHEM_TEST_KDF_ITERS` is set nowhere -
  hem-tool always derives at the SDK's 600 000 rounds and a module
  initialised at another count would refuse every CLI sign-in.
- **The init:** the passphrase and the master secret are generated into
  0600 files under `$RUNNER_TEMP` and masked; `hem-tool status` must show
  `inited: no`; then `EHEM_PASSPHRASE=... hem-tool --url
  http://test.localhost init-device --user ... --email ... --hostname
  test.localhost --master-file <file> --policy <leg>` (init-device checks
  in itself - the module has no clock; a playground takes no
  tls-recover: HTTPS is Caddy's); then `config` over HTTPS must show
  `policy: <leg> (`. Secrets never on a command line, never in
  `$GITHUB_ENV`: each step reads the file in its own `run:`.
- **Labels:** `integration`, then `disposable` (`EHEM_TEST_DISPOSABLE=1`,
  `-V`, last: it reboots, reclaims, wipes - classic and factory - and
  re-initialises the module through hem-tool's own init code with the
  leg's passphrase and policy), each `--no-tests=error` with an output
  log; CTest's Skipped mark in a log fails its step. `disruptive` and
  `physical` never run in CI (REQ-PKG-004).
- **Leak check and upload:** the ctest and init logs are searched for the
  passphrase and the master secret (hex, as generated) before the
  upload; a hit fails the job and nothing is uploaded; only the logs are
  uploaded (7 days).
- **Windows:** no live leg.

**Rationale:** the user's decision of 2026-12-05 that hem-tool mirror the
SDK's live job: an rc of hem-tool 2.0.0 is proven on the virtual HEM
(REQ-PKG-003), so a job that builds the binary and drives a fresh module
through every command the virtual HEM supports is that proof. The two
policy legs exercise the policy-dependent outputs (`keys list --pubkey`,
the raw-ECDH refusal). Initialising with hem-tool's own `init-device`
tests the 2.0 `--policy` path every run and avoids the SDK's test-only
KDF seam, which the shipped binary deliberately lacks. The SDK's job also
runs `disruptive`; hem-tool has no test with that label (cert-install is
`physical`), so the step would run nothing.

**Acceptance criteria:**
- [x] Offline check (`ci_workflow`, unit label,
      c/tests/unit/check_ci_workflow.cmake): the job `live` with the `if:`
      above, the two policy legs, `fail-fast: false`, exactly one 40-hex
      `ref:`, `persist-credentials: false`, `permissions: contents: read`,
      the init through `init-device --master-file` with the leg's policy;
      `-L integration` before `-L disposable`, two skip checks; no
      `-L disruptive|physical`, no `secrets.`, no `EHEM_TEST_KDF_ITERS`;
      `EHEM_TEST_URL` / `EHEM_ALLOW_DISRUPTIVE` / `EHEM_TEST_DISPOSABLE`
      only in `live`; the upload after the leak check; none of the flags
      removed in 2.0.0 (`--passphrase`, `--master-words`,
      `--master-secret-hex`). actionlint 1.7.7 adds no finding to the
      file's two pre-existing ones (unit legs). *(2026-12-05)*
- [x] Local replay: `./dev playground up --policy P` (the job's steps:
      pinned copy, generated .env, loopback check, own image tag,
      project hemtool-pg, init-device over http with --master-file),
      then `./dev test it --playground` and `./dev test disposable
      --playground`: policy none 10/10 + 4/4, policy all three 10/10 +
      4/4; the logs carry neither secret; `playground down` removed
      containers, volumes and image. *(2026-12-05)*
- [ ] A push to a branch: every unit and package leg green, `live`
      skipped (run id recorded).
- [ ] A dispatch on `development`: both legs green (run id, leg times),
      the leak check clean, the artifacts the logs only; the summary
      carries the commit and digests.
- [ ] The user's `c-v2.0.0-rc1` tag push runs `live` green (REQ-PKG-003's
      rc gate; run id recorded).
