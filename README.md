# encedo-hem-tool

`hem-tool` — the command-line client of the [Encedo HEM](https://ence.do)
network cryptographic device: status and check-in, key management, signing
and verification, random bytes, ECDH, HMAC, ciphers and key wrap, HPKE and
X-Wing, key derivation, HOTP/TOTP, attestation, logs and self-test, the
key-storage reclaim, TLS certificate recovery, device initialisation and
wipe, and pairing of the Encedo Auth phone app. One specification
([requirements/](requirements/), [ARCHITECTURE.md](ARCHITECTURE.md) §3),
implemented per language SDK.

> **Status: hem-tool 2.0.0 in preparation (2026-12-13)** - the C
> implementation on SDK [encedo-hem-c-api](https://github.com/KajtomatO/encedo-hem-c-api)
> **2.0.0**, for devices on **firmware 1.3.x**, with the device's 2.0
> features and new commands (milestone T2; verified on the virtual HEM,
> not yet released). `c-v2.0.0-rc1` (on the SDK's 2.0.0-rc1) is a
> pre-release; `c-v2.0.0-rc2` on the SDK's final 2.0.0 is next. The final
> 2.0.0 follows an attended run on a physical firmware 1.3.x device.
>
> **hem-tool 1.3.0 (2026-10-28) remains the release for devices on
> firmware 1.2.2** - hem-tool 2.x refuses them (exit 15). Binaries: the
> [latest release](https://github.com/KajtomatO/encedo-hem-tool/releases/latest)
> here; the SDK's own releases carry no hem-tool from its 1.2.1 on.

| Implementation | Directory | SDK | Version | Device firmware | Platforms |
|---|---|---|---|---|---|
| C | [`c/`](c/) | [encedo-hem-c-api](https://github.com/KajtomatO/encedo-hem-c-api) 1.2.0 | **1.3.0** (`c-v1.3.0`, 2026-10-28) - released | 1.2.2 | Linux x86_64, Windows x86_64 |
| C | [`c/`](c/) | encedo-hem-c-api 2.0.0 (pinned, `c/cmake/sdk-version.cmake`) | **2.0.0** - in preparation; `c-v2.0.0-rc1` pre-release | 1.3.x | Linux x86_64, Windows x86_64 |

## Download

Releases are per implementation, tagged `<impl>-v<version>`. The C tool is
**one file**: `hem-tool-<version>-linux-x86_64.tar.gz` /
`hem-tool-<version>-windows-x86_64.zip` (OpenSSL and libcurl linked in,
nothing to install beside it) plus `SHA256SUMS`. Verify before running:

```sh
sha256sum -c SHA256SUMS --ignore-missing   # Linux
CertUtil -hashfile <file> SHA256            # Windows
```

## Usage

Commands are grouped by what they need - none (`status`, `checkin`,
`init-device`, `init-wizard`, `keys types`), any bearer (`keys`, `sign`,
`verify`, `random`, `ecdh`, `mac`, `cipher`, `hpke`, `xwing`, `kdf`,
`otp`, `attest`, `logs`, `ext list/login`, `config`, `selftest`,
`defrag`, `reboot`), or a passphrase only (`ext pair`, `wipe-device`,
`recovery`); `hem-tool --help` shows the grouped summary, `hem-tool help
<command>` the per-command page with its exit codes. (The 2.0 commands -
`verify`, `ecdh`, `mac`, `cipher`, `hpke`, `xwing`, `kdf`, `otp`,
`attest`, `config`, `defrag`, `keys import` - are not in 1.3.0.)

```bash
hem-tool status                     # no --url needed: defaults to https://my.ence.do
hem-tool keys list --mobile         # any bearer command can push to the paired phone
hem-tool keys types                 # what each key type is for (no device needed)
hem-tool --version                  # tool version, the SDK it embeds, crypto and transport
hem-tool recovery                   # diagnose + fix TLS / certificate / clock trouble
hem-tool --url http://<host> init-wizard   # personalise a wiped device, one question at a time
hem-tool ext pair                   # pair the Encedo Auth app from a terminal QR
```

From 2.0.0 (firmware 1.3.x):

```bash
hem-tool keys gen SECP256R1 --label doc-signing    # prints the new key's KID
hem-tool sign KID --in msg.bin --raw > msg.sig     # ECDSA as DER (--p1363: r||s); msg <= 2048 B
hem-tool verify KID --in msg.bin --sig file:msg.sig   # "signature: valid", or exit 3
hem-tool keys gen CURVE25519 --label inbox --mode HPKE
hem-tool hpke seal KID --in note.txt > note.hpke    # a text envelope
hem-tool hpke open KID --in note.hpke --out note.txt   # a NEW file, mode 0600
hem-tool cipher encrypt AESKID --alg AES256-GCM --in data.bin > data.env
hem-tool otp code SEEDKID                          # TOTP on the device clock
hem-tool defrag check                               # what a storage reclaim would free
hem-tool config                                     # the configuration and the device policy
```

Connection comes from `--url`/`EHEM_URL` (default `https://my.ence.do`;
2.0: it must start with `https://` or `http://`; `http://` is for a
device without its TLS certificate and the key and crypto commands refuse
it - the error lists which commands take which),
credentials from `EHEM_PASSPHRASE`, a hidden prompt on the terminal (2.0)
or `--mobile` (a push to the paired phone; exit 13 = no answer, 14 =
rejected). **Removed in 2.0.0:** `--passphrase` (use `EHEM_PASSPHRASE`,
the prompt or `--mobile`), and `init-device --master-words` /
`--master-secret-hex` (use `EHEM_MASTER_WORDS` / `EHEM_MASTER_SECRET_HEX`
or `--master-file FILE`) - each is refused with exit 2. Byte-string
options take a prefix: `hex:`, `b64:`, `file:` or `text:` (e.g. `--sig
file:msg.sig`, `--info text:v1`). Exit codes: 0 success, 1 failure
(including a request the device rejected), 2 usage error (nothing sent),
12 the crypto library could not be initialised, 13/14 `--mobile`; from
2.0.0, 15 the device firmware is below 1.3.0 and 16 the device's state
forbids the operation (busy, not initialised, storage full ...); and
per-command codes listed in each command's help and in
[conformance/exit-codes.json](conformance/exit-codes.json).

## Building from source

Each implementation builds on its own: for C see [c/README.md](c/README.md)
(`git submodule update --init`, then `cd c && ./dev build`).

## Testing on the virtual HEM

hem-tool 2.0 is tested, like the SDK, on the **virtual HEM**
([hem-playground](https://github.com/encedo/hem-playground), firmware
`v1.3.1-sim`): `cd c && ./dev playground up` starts a local module the way
CI does and `./dev test it --playground` / `./dev test disposable
--playground` run the live suites against it; `./dev test it --virtual`
runs the non-destructive suite on the hosted development module (device
credentials: the environment, else a git-ignored `hem.env` at the
repository root; `./dev help` lists the targets and every variable). In CI the
`live` job (`c-live.yml`, run by C CI on a dispatch and by C release on
`c-v*` tags, where the release waits for it) does the same on a fresh
module per device policy. Certificate installation, the phone
app and firmware 1.2.x devices need a physical device (attended; see
[KNOWN-ISSUES.md](KNOWN-ISSUES.md)).

## Documentation

- [ARCHITECTURE.md](ARCHITECTURE.md) — decisions, the CLI, test policy, the
  implementations, milestones.
- [requirements/](requirements/) — the specification (`REQ-TOOL-*`), the
  per-implementation packaging requirements (`REQ-PKG-*`), the generated
  [TRACE.md](requirements/TRACE.md).
- [conformance/](conformance/) — the vectors every implementation checks.
- [KNOWN-ISSUES.md](KNOWN-ISSUES.md), [BACKLOG.md](BACKLOG.md).
- [REQUIREMENTS-MANAGEMENT.md](REQUIREMENTS-MANAGEMENT.md) — how the work is
  tracked.

## Layout

```
requirements/  conformance/  workplan/  scripts/   the shared layer
c/                                                  the C implementation (CMake; sdk/ submodule)
.github/workflows/                                  c-ci.yml, c-release.yml, c-live.yml
```

## License

MIT (see [LICENSE](LICENSE)). The released C binaries bundle the Encedo HEM
C SDK (MIT), libcurl, OpenSSL (Apache-2.0), cJSON, the BIP39 word list and
Project Nayuki's QR encoder (MIT); their notices ship in each archive's
`LICENSES/`.
