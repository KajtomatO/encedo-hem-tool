---
id: REQ-TOOL-066
title: hem-tool keys import - store an external public key in the device (no private or symmetric import)
status: draft
priority: should
revision: 1   # 2026-12-05 round-3 review: the Live criterion split into what the CI `live` suite proves (c/tests/integration, backend-free: device-to-device round trips) and an attended host-reference criterion (a local computation outside the C tests, still open unless evidence is named); 2026-12-05: drafted for hem-tool 2.0.0 (second set of user decisions, (a))
source: user decision 2026-12-05, second set (a) ("keys import (public-key import, whatever the SDK binds)"); encedo-hem-c-api 2.0.0-rc1 include/ehem/keymgmt.h ehem_key_import / ehem_key_import_params (SDK REQ-KEY-008: scope keymgmt:imp; the 14 asymmetric type names; the RAW public key 1..EHEM_KEY_PUBKEY_MAX 2592 bytes in the type's exact form - SECP* compressed SEC1 33 / 49 / 67 / 33, CURVE25519 32 with the X25519 check, CURVE448 56, ED25519 32, ED448 57, ML-KEM 800 / 1184 / 1568, ML-DSA 1312 / 1952 / 2592 - a wrong one is the device's 400; mode ECDH / ExDSA / ECDH,ExDSA for SECP*, ECDH for ED25519, HPKE and ECDH_RAW* refused with 400; the KID = the first 16 bytes of SHA-1 of the key bytes; 409 = the same key already stored or storage full / busy; 406 = flash write or repository read failed); tests/integration/test_update_import_live.c (an imported-and-deleted key may be refused again after a reboot: fresh keys per live run)
depends_on: ["REQ-TOOL-009", "REQ-TOOL-018", "REQ-TOOL-019", "REQ-TOOL-020", "REQ-TOOL-027", "REQ-TOOL-031", "REQ-TOOL-032", "REQ-TOOL-033", "REQ-TOOL-037", "REQ-TOOL-039"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#3-the-cli"]
---

# hem-tool keys import - store an external public key

hem-tool SHALL provide a `keys import TYPE` subcommand that stores one
external public key of `TYPE` in the device's key repository under a
label and prints the new key's KID.

- **Synopsis:** `keys import TYPE --label LABEL [--in FILE] [--mode MODE]
  [--descr STR]`.
- **`TYPE`:** one of the 14 asymmetric type names (`SECP256R1`,
  `SECP384R1`, `SECP521R1`, `SECP256K1`, `CURVE25519`, `CURVE448`,
  `ED25519`, `ED448`, `MLKEM512`, `MLKEM768`, `MLKEM1024`, `MLDSA44`,
  `MLDSA65`, `MLDSA87`), passed verbatim (the device validates it). The
  help says there is no private-key and no symmetric-key import, and gives
  each type's exact public-key size and form (from `keys types`,
  REQ-TOOL-027).
- **The key:** the raw public key bytes from `--in FILE` or stdin,
  binary-safe, 1..2592 bytes - the form `keys pub --raw` prints for the
  same type (SEC1 compressed for SECP*). PEM / SubjectPublicKeyInfo is not
  accepted; the help shows the OpenSSL one-liner that extracts the raw
  key.
- **`--mode MODE`** (optional, verbatim): `ECDH`, `ExDSA` or `ECDH,ExDSA`
  for SECP* (the imported key gets exactly those flags), `ECDH` for
  ED25519 (added to its ExDSA); ignored by the device for the other types.
  `HPKE`, `ECDH_RAW`, `ECDH_RAW,ExDSA` are refused (exit 2: the device
  refuses them for every import - raw ECDH needs a private key; HPKE seal
  takes an imported key without a flag). Without `--mode` a SECP* key gets
  no usage flag; the help says that `verify` then needs `ExDSA` and
  `ecdh --peer-kid` needs `ECDH`.
- **`--label`, `--descr`:** the `keys gen` limits (REQ-TOOL-009), checked
  first.
- **Output:** the new KID on stdout (32 lowercase hex characters).
- **What it serves** (the help): the peer of `ecdh --peer-kid` and the
  cipher / mac / wrap derived flows, the key of `verify` (ExDSA, ML-DSA),
  an HPKE recipient, an ML-KEM encapsulation target.
- **Auth:** any bearer; one scope, `keymgmt:imp`; HTTPS only.
- **Exit codes:** 0 stored; 2 usage (a missing TYPE or `--label`, an empty
  or unreadable input or one over 2592 bytes, a refused `--mode`, a label
  / descr outside the limits, an `http://` URL - before any request); 16
  the device-state code - 409: the same public key is already stored (its
  KID is the first 16 bytes of SHA-1 of the key bytes; the message says
  so and points at `keys list`), the storage is full or the device busy;
  1 runtime (a device refusal, a 400 included - the message then names
  the likely cause: an unsupported type, a key of the wrong length or not
  a valid key of the type, a mode the type does not take; the device's
  406 - a storage write or read failed); 13 / 14 the `--mobile` outcomes;
  15 the common firmware code.

**Rationale:** user decision 2026-12-05 (second set). Without import the
device can only use its own keys; with it, `verify` checks external
signatures, `ecdh --peer-kid` and the derived cipher / mac / wrap flows
name a stored peer, and HPKE / ML-KEM / X-Wing seal to a stored
recipient. Raw bytes in the `keys pub --raw` form keep the import the
exact inverse of the export and need no ASN.1 parser in the tool. The
409 hint matters because the device deduplicates by content: importing
the same key twice is a state refusal, not an error in the key.

**Acceptance criteria:**
- [ ] Unit (fake transport; the SDK's tests/unit/test_keymgmt.c
      `test_import_minimal` / `test_import_full_body`): `keys import
      CURVE25519 --label peer` with 3 bytes on stdin sends exactly `{type,
      label, pubkey}` with scope `keymgmt:imp` and prints the reply's KID;
      `--mode ECDH,ExDSA --descr d` adds `mode` and `descr`.
- [ ] Unit: `--mode HPKE`, `--mode ECDH_RAW`, no `--label`, an empty
      input, a 2593-byte input, a 65-byte label -> exit 2 with zero
      transport calls.
- [ ] Unit: 409 -> exit 16 with the same-key hint; 400 -> exit 1 (not 2)
      with the cause list; 406 -> exit 1; one acquisition.
- [ ] Live, CI (`live` job, every policy leg; `EHEMTEST` labels;
      test_keys_live.c): `keys import SECP256R1` of a stored pair's `keys
      pub --raw` bytes -> exit 16 with the same-key hint (the device keeps
      one record per public key); after the pair is deleted the import
      prints a kid, `verify` with it accepts a signature the pair made,
      and the same key again -> exit 16.
- [ ] Live, attended host reference (outside the C suite; fresh keys per
      run): a locally generated X25519 key imported with `--mode ECDH` ->
      `ecdh --peer-kid` from a device CURVE25519 key equals the local ECDH;
      a P-256 key with `--mode ExDSA` and an ML-DSA-65 key (OpenSSL 3.5) ->
      `verify` accepts local signatures; `keys pub` of the imported key
      returns the input bytes. Open (no run yet).
