---
id: REQ-TOOL-056
title: hem-tool ecdh - ECDH with a device key - the raw shared secret, its hash, or HKDF output; the raw-secret refusal observable
status: draft
priority: should
revision: 1   # 2026-12-05 round-3 review: the Live criterion split into what the CI `live` suite proves (c/tests/integration, backend-free: device-to-device round trips) and an attended host-reference criterion (a local computation outside the C tests, still open unless evidence is named); 2026-12-05: drafted for hem-tool 2.0.0 (second set of user decisions, (a))
source: user decision 2026-12-05, second set (a) ("ecdh (+ ECDH-HKDF, makes the ECDH_RAW key mode / raw_ecdh_enabled policy observable)"); encedo-hem-c-api 2.0.0-rc1 include/ehem/crypto.h ehem_ecdh (SDK REQ-OPS-004: one peer, ext_kid XOR pubkey 1..EHEM_ECDH_PUBKEY_MAX 67 bytes in the curve's format; alg NULL = the raw Z at full length, gated by the device policy raw_ecdh_enabled or a key of mode ECDH_RAW / ECDH_RAW,ExDSA, else 403 after the agreement with the SDK detail "raw ECDH needs device policy raw_ecdh_enabled or a key created with mode ECDH_RAW"; a hash selector SHA2-* / SHA3-* not gated; "HKDF-*" refused locally) and ehem_ecdh_hkdf (SDK REQ-OPS-013: HKDF-SHA2-256 / -384 / -512, per item salt / info 0..128 bytes, info not starting "encedo-", len 16..128 or the default 32 / 48 / 64, never Z, not gated); include/ehem/system.h EHEM_POLICY_RAW_ECDH_ENABLED
depends_on: ["REQ-TOOL-009", "REQ-TOOL-018", "REQ-TOOL-019", "REQ-TOOL-020", "REQ-TOOL-031", "REQ-TOOL-032", "REQ-TOOL-033", "REQ-TOOL-034", "REQ-TOOL-037", "REQ-TOOL-038", "REQ-TOOL-039", "REQ-TOOL-040"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#3-the-cli"]
---

# hem-tool ecdh - ECDH with a device key

hem-tool SHALL provide an `ecdh KID` subcommand that has the device run an
ECDH agreement between its private key `KID` and one peer and outputs the
raw shared secret, a digest of it, or HKDF output derived from it inside
the device, reporting the device's refusal of the raw secret with its own
exit code.

- **Synopsis:** `ecdh KID (--peer-kid KID2 | --peer-pub FILE) [--hash H |
  --hkdf ALG [--salt BYTES] [--info BYTES] [--len N]] [--out FILE | --hex
  | --raw]`.
- **The key:** an ECDH private key - P-256, P-384, P-521, secp256k1,
  X25519, X448 with a mode carrying ECDH (`ECDH`, `ECDH,ExDSA`,
  `ECDH_RAW`, `ECDH_RAW,ExDSA`; a CURVE25519 / CURVE448 key unless it was
  made with mode `HPKE`), or an Ed25519 key with ECDH.
- **The peer:** exactly one of `--peer-kid KID2` (a key on the device of
  the same curve with ECDH; X25519 and Ed25519+ECDH mix) and `--peer-pub
  FILE` (the raw public key, 1..67 bytes: compressed SEC1 for the NIST
  curves and secp256k1 - the form of `keys pub --raw` - raw 32 / 56 bytes
  for X25519 / X448, and for an Ed25519 key the peer's 32-byte X25519
  u-coordinate). The same option names and forms as `otp derive`.
- **Three outputs:**
  - neither `--hash` nor `--hkdf`: the raw shared secret Z at full length
    (32 bytes P-256 / secp256k1 / X25519, 48 P-384, 66 P-521, 56 X448).
    The device returns it only when its policy has `raw_ecdh_enabled`
    (REQ-TOOL-034) or the key was made with mode `ECDH_RAW` /
    `ECDH_RAW,ExDSA` (REQ-TOOL-009); otherwise it refuses after the
    agreement and hem-tool exits 3 with `the device refused the raw
    shared secret: its policy lacks raw_ecdh_enabled and the key lacks
    mode ECDH_RAW - use --hash or --hkdf, or a key made with --mode
    ECDH_RAW`;
  - `--hash H` (`SHA2-256`, `SHA2-384`, `SHA2-512`, `SHA3-256`,
    `SHA3-384`, `SHA3-512`): that digest of Z (32 / 48 / 64 bytes); not
    gated - any ECDH key;
  - `--hkdf ALG` (`HKDF-SHA2-256`, `HKDF-SHA2-384`, `HKDF-SHA2-512`): RFC
    5869 HKDF over Z inside the device with `--salt` (0..128 bytes, none
    when absent), `--info` (0..128 bytes, used as is, not starting
    `encedo-`) and `--len N` (16..128; default 32 / 48 / 64 by the hash);
    Z never leaves the device and the output equals any RFC 5869 HKDF over
    the same Z; not gated. One derivation per run.
  `--salt`, `--info` and `--len` without `--hkdf`, and `--hash` with
  `--hkdf`, are exit 2.
- **Output:** padded base64 plus a newline (`--hex`: lowercase hex;
  `--raw`: the bytes alone); `--out FILE` writes the raw bytes. All three
  outputs are secret (REQ-TOOL-038): `--out` is new-file-only, stdout on a
  terminal gets the warning, the tool's copies are wiped.
- **Auth:** any bearer (REQ-TOOL-019); one scope, `keymgmt:use:<KID>` (the
  device checks no scope on the peer key) - one login or one push. HTTPS
  only.
- **Exit codes:** 0 done; 3 the raw secret refused (a 403 to a request
  without `--hash` / `--hkdf`); 2 usage (a missing or malformed KID /
  KID2, neither or both peers, an unreadable or empty `--peer-pub` file
  or one over 67 bytes, an unknown `--hash` / `--hkdf` literal, the
  option combinations above, `--len` outside 16..128, a REQ-TOOL-040
  refusal, an info starting `encedo-`, more than one of `--out` / `--hex`
  / `--raw`, an existing `--out` path, an `http://` URL - before any
  request); 1 runtime (a device refusal, a 400 included - the message
  then names the likely cause: the key is not an ECDH private key, the
  peer is on another curve or lacks ECDH, the public key is not a valid
  point; a key not found, naming the KID or the peer; a 403 with `--hash`
  / `--hkdf`; the device's 406); 13 / 14 the `--mobile` outcomes; 15 / 16
  the common firmware / device-state codes.

**Rationale:** user decision 2026-12-05 (second set). ECDH is the device's
key-agreement primitive (TLS, ECIES, Signal-style handshakes), and the
raw-secret rule is a firmware 1.3.x policy decision fixed at
initialisation (REQ-TOOL-034) - until now the tool let an operator set it
but never see it act (live run 2, observation O4). A distinct exit 3 for
the refusal makes the policy and the `ECDH_RAW` mode testable from a
script. The hashed and HKDF forms are the safe defaults the help
recommends: HKDF in the device keeps Z inside it and needs no policy.
One HKDF item per run keeps the option set small; the SDK's batch of up to
eight is an API convenience (several runs give the same outputs).

**Acceptance criteria:**
- [ ] Unit (fake transport; replies shaped as the SDK's tests/unit/test_ecdh.c
      `ECDH_RESP` and the `{"hkdf":[...]}` replies of test_ecdh_hkdf.c):
      `ecdh KID --peer-kid KID2` sends exactly `{kid, ext_kid}`;
      `--peer-pub F --hash SHA3-256` `{kid, pubkey, alg: "SHA3-256"}`;
      `--peer-pub F --hkdf HKDF-SHA2-384 --salt hex:00 --info text:app
      --len 16` the one-item `hkdf_args` body; stdout is the base64 of the
      scripted bytes; `--hex`, `--raw`, `--out` (REQ-TOOL-038 criteria)
      switch the output.
- [ ] Unit: a 403 to the request without `--hash` / `--hkdf` -> exit 3 with
      the message above; the same 403 with `--hash` -> exit 1.
- [ ] Unit: every usage case above -> exit 2 with zero transport calls;
      `--len 16`, `--len 128`, `--info text:encedo` are sent.
- [ ] Unit: device 400 -> exit 1 (not 2) with the hint; 404 -> exit 1
      naming KID or KID2; 406 -> exit 1; 409 -> exit 16; one acquisition.
- [ ] Live, CI (`live` job, every policy leg; test_ecdh_mac_live.c): two
      SECP256R1 keys A, B: `--hash SHA2-256` and `--hkdf HKDF-SHA2-256
      --info --len 42` equal both ways; `--peer-pub` of B's `keys pub
      --raw` equals `--peer-kid B`; raw: exit 0 and equal both ways under
      `raw_ecdh_enabled`, exit 3 naming raw_ecdh_enabled and ECDH_RAW
      without it; a key made `--mode ECDH_RAW` gives the raw secret under
      every policy.
- [ ] Live, attended host reference (outside the C suite): a CURVE25519
      `ECDH` key and a local X25519 peer - `--hash SHA2-256` equals
      SHA-256 of the locally computed Z, `--hkdf` equals a local RFC 5869
      HKDF over Z, a raw Z (ECDH_RAW key, or the policy) equals the local
      value. Evidence: the round3-ops1 run on the hosted virtual HEM
      (2026-12-05, policy 0x7: raw Z, SHA-256(Z), HKDF with salt / info /
      len 42 all equal to a local X25519 computation), a one-off python
      driver, not repeatable in CI.
