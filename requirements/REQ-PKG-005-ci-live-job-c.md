---
id: REQ-PKG-005
title: C implementation - the live CI job: a fresh virtual HEM per policy leg, initialised by hem-tool itself, the integration then disposable labels; a reusable workflow run by C CI on dispatch and by C release on c-v tags, the release waiting for it
status: draft
priority: must
revision: 5   # 2026-12-13 (the SDK pin moved to v2.0.0, REQ-PKG-001 rev 3): the hem-playground pin follows the SDK's v2.0.0 live job - c740331faca2835cb5ce883f5ea39add7b1c1330 (hem-playground main of 2026-12-13), was f475f49 (the SDK's v2.0.0-rc1); f475f49..c740331 changes the Manager web UI, the playground page's CSS and the Manager-commit build argument only - nothing under server/sim/, firmware string still v1.3.1-sim; the rule ("the commit the SDK's live job pins") is unchanged. Record only, no meaning change. Later the same day: the local-replay criterion records the replay at c740331 with the reworked ./dev (REQ-PKG-004 rev 4: the playground cloned from GitHub at the pin) - record only. Rev 4 = 2026-12-05 (user decision "Make release wait"): the job moves into the reusable workflow .github/workflows/c-live.yml (on: workflow_call only, no concurrency of its own, nothing depending on its own trigger); c-ci.yml calls it on workflow_dispatch only, c-release.yml calls it on c-v* tags and its release job needs [linux, windows, live] - a tag runs the job once and a failing leg publishes no release; c-release's write permission moves to the release job; ./dev playground reads the pin from c-live.yml; the offline check covers the three files (after review, same day: it also rejects a job-level `if:` on the live job, any `continue-on-error` in c-live.yml or c-release.yml, and a second job calling c-live.yml in either caller). Rev 3 = 2026-12-05 (round 3, as built): `integration` then `disposable` - no `disruptive` step (the label is empty, REQ-PKG-004 rev 3); the master secret through --master-file (a 0600 file) instead of EHEM_MASTER_SECRET_HEX; no separate `checkin` (init-device checks in itself); the hem-tool status `inited: no` precheck; the offline check landed; local replay done. Rev 2 = 2026-12-05 (second set of user decisions, (b)): the workflow-check criterion names the three flags removed in 2.0.0. Rev 1 = 2026-12-05: drafted for hem-tool 2.0.0 from the user decision of 2026-12-05 (a CI live job mirroring the SDK's) and the critique of the 2026-12-05 design drafts (sections 1 and 9); the shape of the SDK's REQ-BUILD-012 rev 5 with hem-tool's differences
source: user decision 2026-12-05 (decision 2: "a CI live job mirroring the SDK's"; decision 1: an rc is verified on the virtual HEM; "Make release wait": the release is not published unless the live job passed on the same tag); encedo-hem-c-api 2.0.0-rc1 REQ-BUILD-012 rev 5 and .github/workflows/ci.yml job `live` (dispatch and v* tags; matrix policy 0x0 / 0x7, fail-fast false; hem-playground at f475f49f0d85c915977a7e0544720f994b75ea17 - at v2.0.0 (REQ-BUILD-012 rev 8, 2026-12-13) c740331faca2835cb5ce883f5ea39add7b1c1330, both SDK live legs green there (dispatch 49101753917) - without persisted credentials; a generated .env and a self-signed P-256 attestation pair; Compose ports on 127.0.0.1 only; EHEM_TEST_URL=https://test.localhost and Caddy's local root as EHEM_TEST_CACERT; integration, then disruptive, then disposable; a skipped test fails the step; a passphrase leak check before the ctest logs are uploaded; the image digests in the job summary; the event-scoped concurrency group), REQ-TEST-010 rev 3 (the disposable guard), the EHEM_TEST_KDF_ITERS seam (test-only; the module stores the key its init derived); hem-playground facts (no RTC until a check-in through api.encedo.com; no down gap at a restart)
applies_to: ["c"]
depends_on: ["REQ-PKG-004", "REQ-TOOL-014", "REQ-TOOL-021", "REQ-TOOL-022", "REQ-TOOL-034"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#4-testing-policy", "ARCHITECTURE.md#5-implementations"]
---

# C implementation - the live CI job

The reusable workflow `c-live.yml` SHALL run a job `live` on Linux once
per device policy set - none and
all three policies (the SDK's 0x0 / 0x7 legs) - each leg starting a
fresh hem-playground module at the SDK's pinned commit, initialising it
with the hem-tool binary it built (`init-device --policy` of the leg, a
generated passphrase and master secret, no repository secret, the
default key-derivation count) and running the `integration`, then the
`disposable` label against it, uploading only the ctest logs after
checking that they carry neither the passphrase nor the master secret.
`c-ci.yml` SHALL call it on `workflow_dispatch` only, and `c-release.yml`
on pushes of `c-v*` tags, where the release job SHALL need it: no
release or pre-release is published unless both legs passed on that tag.

- **Placement and triggers:** the job `live` of
  `.github/workflows/c-live.yml`, `on: workflow_call` only, top-level
  `permissions: contents: read`. In a called workflow `github.event_name`
  and `github.ref` are the caller's: the job has no `if:` and nothing in
  it depends on its own trigger; it checks out the caller's commit.
  - **C CI** (`c-ci.yml`): a caller job `live` (`uses:
    ./.github/workflows/c-live.yml`, `if: github.event_name ==
    'workflow_dispatch'`, `permissions: contents: read`); every push and
    every pull request shows it skipped. The workflow-level concurrency
    group is `c-ci-${{ github.event_name }}-${{ github.ref }}`, so a push
    does not cancel a dispatched live run.
  - **C release** (`c-release.yml`): a caller job `live` (`if:
    startsWith(github.ref, 'refs/tags/c-v')`, `permissions: contents:
    read`); the `release` job has `needs: [linux, windows, live]`, so a
    tag runs the live job once and a failing leg publishes nothing. The
    workflow's permission is `contents: read`; `contents: write` is the
    release job's alone.
  - **No concurrency in `c-live.yml`:** the caller's group governs the
    called run; a group declared in the called workflow is resolved with
    the caller's context, and one equal to the caller's deadlocks.
  - Neither caller passes a secret (no `secrets:`).
- **The leg:** `ubuntu-latest`, matrix `policy: 'none'` and
  `'raw_ecdh_enabled,pubkey_in_search,pubkey_in_list'` (the names
  `--policy` takes, REQ-TOOL-034), `fail-fast: false`, 45 min,
  `permissions: contents: read`, no `secrets.` reference; hem-tool built
  in submodule mode with gcc and OpenSSL (what ships), tests on.
- **The module:** as the SDK's job - hem-playground at the full 40-hex
  commit the SDK's live job pins (c740331faca2835cb5ce883f5ea39add7b1c1330
  with the SDK at v2.0.0, f475f49 with v2.0.0-rc1; never a branch), `persist-credentials: false`, its `manager` submodule
  over HTTPS, `.env` generated in the job (session secret, data key, a
  self-signed P-256 attestation pair), the loopback-only Compose check,
  `EHEM_TEST_URL` / `EHEM_URL` `https://test.localhost`, Caddy's local
  root as `EHEM_TEST_CACERT`, `EHEM_TEST_PACE_MS=0`, one attempt per test;
  the commit, image digests, the app's openssl package and the step
  timings in the job summary; `compose down -v` in an `always()` step.
  `./dev playground` reads the pin from `c-live.yml`.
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
through every command the virtual HEM supports is that proof - and the
user's decision of 2026-12-05 ("Make release wait") makes it a hard gate
of the tag: the release job waits for it, so a pre-release can no longer
be published before (or despite) a red live leg. One reusable workflow
keeps one definition of the job for both callers, and the tag runs it
once. The two
policy legs exercise the policy-dependent outputs (`keys list --pubkey`,
the raw-ECDH refusal). Initialising with hem-tool's own `init-device`
tests the 2.0 `--policy` path every run and avoids the SDK's test-only
KDF seam, which the shipped binary deliberately lacks. The SDK's job also
runs `disruptive`; hem-tool has no test with that label (cert-install is
`physical`), so the step would run nothing.

**Acceptance criteria:**
- [x] Offline check (`ci_workflow`, unit label,
      c/tests/unit/check_ci_workflow.cmake, rev 4 shape: reads
      `c-live.yml`, `c-ci.yml` and `c-release.yml`): `c-live.yml` has
      `on: workflow_call` alone, `permissions: contents: read`, no
      `concurrency:`, no `github.event_name` / `github.ref`, no write
      permission; C CI's caller `live` uses it on a dispatch only with
      `contents: read` and keeps the concurrency group; C release's caller
      `live` uses it on `c-v*` tags with `contents: read`, `release`
      needs `[linux, windows, live]`, and `contents: write` is in the
      release job only; neither caller passes `secrets`; the live labels
      and `EHEM_TEST_URL` / `EHEM_TEST_PASSPHRASE` /
      `EHEM_ALLOW_DISRUPTIVE` / `EHEM_TEST_DISPOSABLE` /
      `EHEM_TEST_CACERT` appear in neither caller. The job `live` of
      `c-live.yml`: the two policy legs, `fail-fast: false`, exactly one 40-hex
      `ref:`, `persist-credentials: false`, `permissions: contents: read`,
      the init through `init-device --master-file` with the leg's policy;
      `-L integration` before `-L disposable`, two skip checks; no
      job-level `if:` and no `continue-on-error` (a red leg fails the
      call, so the release waits for a real pass); each caller calls
      `c-live.yml` from exactly one job; no
      `-L disruptive|physical`, no `secrets.`, no `EHEM_TEST_KDF_ITERS`;
      `EHEM_TEST_URL` / `EHEM_ALLOW_DISRUPTIVE` / `EHEM_TEST_DISPOSABLE`
      only in `live`; the upload after the leak check; none of the flags
      removed in 2.0.0 (`--passphrase`, `--master-words`,
      `--master-secret-hex`) in any of the three files. Rev 3: actionlint
      1.7.7 added no finding to c-ci.yml's two pre-existing ones (unit
      legs). Rev 4: the gate fails on copies broken one rule at a time
      (50 mutations, each rule above); actionlint not installed - the
      three files parse as YAML and their jobs / needs / uses / if /
      permissions were checked structurally. *(2026-12-05)*
- [x] Local replay: `./dev playground up --policy P` (the job's steps:
      pinned copy, generated .env, loopback check, own image tag,
      project hemtool-pg, init-device over http with --master-file),
      then `./dev test it --playground` and `./dev test disposable
      --playground`: policy none 10/10 + 4/4, policy all three 10/10 +
      4/4; the logs carry neither secret; `playground down` removed
      containers, volumes and image. *(2026-12-05)* *(2026-12-13, at
      c740331, with the reworked `./dev`: `playground up` cloned
      github.com/encedo/hem-playground at the pin, the second leg reused
      the clone; both legs 10/10 + 4/4 with one attempt per test and no
      skip; `playground down` left no hemtool-pg container, volume or
      image.)*
- [ ] A push to a branch: every unit and package leg green, `live`
      skipped (run id recorded).
- [ ] A dispatch on `development`: both legs green (run id, leg times),
      the leak check clean, the artifacts the logs only; the summary
      carries the commit and digests. (Rev 3 shape: C CI 47525772087,
      2026-12-05 - to repeat with the reusable workflow.)
- [ ] A `c-v*` tag push: C release runs `live` (both legs) and its
      `release` job starts only after it passed; C CI on the tag shows
      `live` skipped (run ids recorded). (Rev 3 shape, before the
      release waited: `c-v2.0.0-rc1`, C CI 47526932548 green.)
