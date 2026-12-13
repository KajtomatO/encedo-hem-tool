# hem-tool — C implementation

Built on the [Encedo HEM C SDK](https://github.com/KajtomatO/encedo-hem-c-api)
through its public API only. The SDK this tree is built against is pinned
once, in [`cmake/sdk-version.cmake`](cmake/sdk-version.cmake), as two values:
`HEM_TOOL_SDK_VERSION` (the SDK's API / CMake version, `2.0.0`) and
`HEM_TOOL_SDK_TAG` (its release label, `2.0.0` - the submodule's tag
`v2.0.0` and the package the release downloads; `2.0.0-rc1` until
2026-12-13). An SDK release candidate builds as its final version, so only
the label tells them apart.

hem-tool 2.0.0 (this tree, in preparation) supports devices on firmware
1.3.x; for a device on firmware 1.2.2 use hem-tool 1.3.0.

## Build and test (submodule mode)

```sh
git submodule update --init          # sdk/ at the pinned SDK tag (v2.0.0)
./dev build                          # Debug build in build/ (gcc, OpenSSL backend)
./dev test unit                      # the offline suite + gates
./dev ci                             # the unit suite with gcc and clang
./dev test unit --wolfssl            # the other SDK backend (build-wolfssl/)
./dev test unit --asan               # ASan + UBSan (build-asan/)
./dev tool status                    # run hem-tool on the device (environment, else ../hem.env)
./dev target                         # which device `test it` and `tool` would use, and why
./dev help                           # every command, option, target and variable dev reads
```

Dependencies: a C99 compiler, CMake ≥ 3.20, Ninja, libcurl and OpenSSL
development packages, cmocka (`sdk/scripts/install-deps-linux.sh --yes`
installs them on Debian/Ubuntu; Windows: MSYS2 UCRT64 with the same set).
The configure fails when the pin's label is neither its version nor the
version plus `-rcN`, or when `sdk/` is not at the tag `v<label>`.

In submodule mode the SDK is compiled from `sdk/` and linked statically;
the tests link the SDK's test support, the target `ehem::test-support` (its
fake transport and hidden test seams). `-DEHEM_CRYPTO_BACKEND=wolfssl`
selects the other SDK backend.

## Live tests

Five CTest labels (ARCHITECTURE.md §4):

| Label | What | Gate | Run with |
|---|---|---|---|
| `unit` | 45 entries: 38 test programs, the forced-mismatch CLI run, 6 gates; offline | none | `./dev test unit` |
| `integration` | 10 tests: every command family against a live module, `EHEMTEST` keys only | `EHEM_TEST_URL` + `EHEM_TEST_PASSPHRASE` | `./dev test it [--virtual \| --playground]` |
| `disposable` | 4 tests: reboot, defrag, classic and factory wipe + re-init | a local module the run created (`EHEM_TEST_DISPOSABLE=1`, loopback, `-sim` firmware) | `./dev test disposable --playground` |
| `physical` | cert-install (reboots; needs the real cloud certificate) | `EHEM_ALLOW_DISRUPTIVE=1`; skips on `-sim` | `./dev test physical` (attended) |
| `disruptive` | none in 2.0.0 | `EHEM_ALLOW_DISRUPTIVE=1` | `./dev test it -d` |

A live test without its gate skips (exit 77). Where to run them:

- **A local virtual HEM** - the CI way:

  ```sh
  ./dev playground up [--policy LIST]  # hem-playground at the CI's pinned commit, on 127.0.0.1
  ./dev test it --playground           # integration against it (unpaced, one attempt)
  ./dev test disposable --playground   # reboot / defrag / wipe + re-init of that module
  ./dev tool --playground status       # hem-tool against it (its CA and passphrase)
  ./dev playground status
  ./dev playground down                # containers, volumes, image and generated files removed
  ```

  `up` clones github.com/encedo/hem-playground at the commit `c-live.yml`
  pins into `build-playground/hem-playground.clone` (reused while it is
  at the pin and unmodified) and copies its tracked files to the work
  copy; `HEM_PLAYGROUND_SRC` (opt-in, no default) copies a checkout of
  yours instead (it must be at the pin, else `HEM_PLAYGROUND_ANY_COMMIT=1`).
  It generates the module's `.env`, refuses a module that is not
  loopback-only or ports 80 / 443 already taken, and initialises it with
  this hem-tool's `init-device --policy LIST` (default `none`; or a comma
  list of `raw_ecdh_enabled`, `pubkey_in_search`, `pubkey_in_list`). The
  passphrase and master secret live in 0600 files under
  `build-playground/` (`HEM_PLAYGROUND_WORK`, git-ignored, kept by
  `./dev clean`). Compose project `hemtool-pg`, image
  `hemtool-pg-app:<pin>` - your own playground project, images and
  volumes are not touched. Docker runs through `sg docker` when the
  session lacks the group.
- **The hosted virtual HEM** (shared with the SDK's suite):
  `./dev test it --virtual` and `./dev tool --virtual <args>` take
  `VIRTUAL_EHEM_URL` / `VIRTUAL_EHEM_PASSPHRASE` from the environment or
  `hem.env`. Non-destructive only: `--virtual` is refused with `-d` and
  with `disposable`; never run two suites against it at once (both sweep
  `EHEMTEST` keys).
- **A physical device:** `EHEM_TEST_URL` / `EHEM_TEST_PASSPHRASE` for
  `./dev test it` (and `./dev test physical`, the attended cert-install
  run), `EHEM_URL` / `EHEM_PASSPHRASE` for `./dev tool`.

Device credentials: the environment wins. dev reads `hem.env` at the
repository root (`../hem.env` from here; git-ignored, keep it 0600) only
when the command's main variable is unset (`EHEM_TEST_URL` for the
tests, `EHEM_URL` for `tool`, either `VIRTUAL_EHEM_*` for `--virtual`),
and a variable already set in the environment - even to an empty value,
which cancels hem.env's - is never replaced by hem.env's; `./dev tool --url URL ...` reads no hem.env at all. `./dev
help` lists every variable and shows an example `hem.env`. When the
tests have no `EHEM_TEST_URL` but `EHEM_URL` is set, dev asks whether to
run them on `EHEM_URL` (and to use `EHEM_PASSPHRASE`, only for that same
device); `./dev test physical` asks its own question (it installs a
certificate and reboots the device). The answers are kept for the
terminal session (`./dev forget` drops them) and `--use-ehem-url` is the
non-interactive yes (a set `EHEM_TEST_URL` still wins, with a warning).
Without a terminal, or after a no, the run stops before anything is
built. `--virtual` uses hem.env's `VIRTUAL_EHEM_PASSPHRASE` only with
hem.env's own `VIRTUAL_EHEM_URL`. `./dev target [--virtual |
--playground | --use-ehem-url]` shows the resulting device and where
each value came from, and sends nothing. `./dev test it` runs as the
SDK's dev at v2.0.0 does: unpaced (`EHEM_TEST_PACE_MS`, ms before each
request, sets a pace) and up to 3 attempts per failing test
(`EHEM_TEST_REPEAT`; `1` shows a flake instead of hiding it).

In CI the `live` job of `../.github/workflows/c-live.yml` does what
`playground up` + `test it` + `test disposable` do, on a fresh module per
device policy: C CI runs it on a dispatch, C release on `c-v*` tags,
before anything is published (`docs/RELEASING.md`).

## Package mode (the release build)

```sh
scripts/release/fetch-sdk.sh linux deps-sdk           # the pinned label's static package, checksum-verified
cmake -S . -B build-pkg -G Ninja -DHEM_TOOL_SDK_MODE=package \
      -DCMAKE_PREFIX_PATH=$PWD/deps-sdk/encedo-hem-2.0.0-linux-x86_64 \
      -DOPENSSL_USE_STATIC_LIBS=ON -DCMAKE_BUILD_TYPE=Release
cmake --build build-pkg                                # one-file hem-tool, no tests
```

`fetch-sdk.sh` takes the label from the pin unless one is given first.
`scripts/release/package.sh` does this plus the release asserts and the
archive - and refuses a final `c-vX.Y.Z` tag on an `-rc` SDK label;
[docs/RELEASING.md](docs/RELEASING.md) has the procedure, including how to
bump the SDK pin.

## Layout

```
CMakeLists.txt  cmake/sdk-version.cmake  dev
sdk/            the SDK submodule
src/            the commands (hem-tool-core) + main.c; vendor/qrcodegen/ (MIT, verbatim)
tests/          unit/ (the offline suite and the gates), integration/, disposable/,
                physical/, support/ (the live harness)
scripts/release/  fetch-sdk.sh, package.sh, release-notes.sh
docs/RELEASING.md
```
