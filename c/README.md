# hem-tool — C implementation

Built on the [Encedo HEM C SDK](https://github.com/KajtomatO/encedo-hem-c-api)
through its public API only. The SDK this tree is built against is pinned
once, in [`cmake/sdk-version.cmake`](cmake/sdk-version.cmake), as two values:
`HEM_TOOL_SDK_VERSION` (the SDK's API / CMake version, `2.0.0`) and
`HEM_TOOL_SDK_TAG` (its release label, `2.0.0-rc1` - the submodule's tag
`v2.0.0-rc1` and the package the release downloads). An SDK release
candidate builds as its final version, so only the label tells them apart.

hem-tool 2.0.0 (this tree, in preparation) supports devices on firmware
1.3.x; for a device on firmware 1.2.2 use hem-tool 1.3.0.

## Build and test (submodule mode)

```sh
git submodule update --init          # sdk/ at the pinned SDK tag (v2.0.0-rc1)
./dev build                          # Debug build in build/ (gcc, OpenSSL backend)
./dev test unit                      # the offline suite + gates
./dev ci                             # the unit suite with gcc and clang
./dev test unit --wolfssl            # the other SDK backend (build-wolfssl/)
./dev test unit --asan               # ASan + UBSan (build-asan/)
./dev tool status                    # run hem-tool with the device credentials sourced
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

  `up` copies the tracked files of `HEM_PLAYGROUND_SRC` (default
  `../../hem-playground`, which must be at the commit `c-live.yml` pins -
  else `HEM_PLAYGROUND_ANY_COMMIT=1`; cloned from GitHub when absent),
  generates its `.env`, refuses a module that is not loopback-only or
  ports 80 / 443 already taken, and initialises it with this hem-tool's
  `init-device --policy LIST` (default `none`; or a comma list of
  `raw_ecdh_enabled`, `pubkey_in_search`, `pubkey_in_list`). The passphrase
  and master secret live in 0600 files under `build-playground/`
  (`HEM_PLAYGROUND_WORK`, git-ignored, kept by `./dev clean`). Compose
  project `hemtool-pg`, image `hemtool-pg-app:<pin>` - your own playground
  project, images and volumes are not touched. Docker runs through `sg
  docker` when the session lacks the group.
- **The hosted virtual HEM** (shared with the SDK's suite):
  `./dev test it --virtual` and `./dev tool --virtual <args>` take
  `VIRTUAL_EHEM_URL` / `VIRTUAL_EHEM_PASSPHRASE` from the environment or
  `hem.env`. Non-destructive only: `--virtual` is refused with `-d` and
  with `disposable`; never run two suites against it at once (both sweep
  `EHEMTEST` keys).
- **A physical device:** `hem.env` (git-ignored; `EHEM_URL`,
  `EHEM_PASSPHRASE`, `EHEM_TEST_URL`, `EHEM_TEST_PASSPHRASE`) holds its
  credentials for `./dev tool` and `./dev test it`; `./dev test physical`
  is the attended cert-install run. Against the hosted module and a
  physical device `./dev test it` paces requests (150 ms) and retries a
  failed test (3 attempts).

In CI the `live` job of `../.github/workflows/c-live.yml` does what
`playground up` + `test it` + `test disposable` do, on a fresh module per
device policy: C CI runs it on a dispatch, C release on `c-v*` tags,
before anything is published (`docs/RELEASING.md`).

## Package mode (the release build)

```sh
scripts/release/fetch-sdk.sh linux deps-sdk           # the pinned label's static package, checksum-verified
cmake -S . -B build-pkg -G Ninja -DHEM_TOOL_SDK_MODE=package \
      -DCMAKE_PREFIX_PATH=$PWD/deps-sdk/encedo-hem-2.0.0-rc1-linux-x86_64 \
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
