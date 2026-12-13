---
id: REQ-TOOL-027
title: hem-tool key-type documentation - keys gen -h lists every creatable type, keys types explains each, from one table checked against the classifier
status: draft
priority: should
revision: 4   # 2026-12-05: hem-tool 2.0 (SDK 2.0.0-rc1, firmware 1.3.x) - 24 creatable types (SHA1, the OTP seed, in a new group), exact raw signature sizes (the classifier's sig_len; DER sizes gone), the modes each type takes (ECDH_RAW, HPKE), the NIST default re-founded ("no usage flag"), the command hints of 2.0 (verify, ecdh, cipher, mac, hpke, xwing, kdf, otp; "random --kid" gone). Meaning change -> draft, section 6.2 impact to run before approval. Rev 3 = 2026-10-27 (STEP-T1-010): moved from encedo-hem-c-api at 1.2.0. Rev 2 = 2026-10-13 (STEP-M12-040): criteria recorded
source: user request 2026-10-10 ("key types in hem-tool"); user decision 2026-12-05 (scope "Everything bound": the SHA1 type and the new modes); encedo-hem-c-api 2.0.0-rc1 include/ehem/keymgmt.h ehem_key_create_params (the 24 type names, the six modes and their effect per type), ehem_key_type_info (family, modes, roles, pubkey_len, sig_len - "EXACT byte length of a signature ... raw r || s ... 64 / 96 / 132 / 64, ED25519 64, ED448 114, MLDSA 2420 / 3309 / 4627"; "the 1.x members sig_der and sig_max_len ... are gone"), EHEM_KEY_FAMILY_HMAC_SHA1, docs/API-GUIDE.md "Migrating from 1.x"; SDK REQ-TEST-004 (the creatable-type matrix); REQ-TOOL-009 rev 4; moved from encedo-hem-c-api (requirements/REQ-TOOL-027-key-types.md at v1.2.0) by user decision 2026-10-27
depends_on: ["REQ-TOOL-009", "REQ-KEY-006", "REQ-TOOL-020"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#3-the-cli", "ARCHITECTURE.md#7-milestones"]
---

# hem-tool key-type documentation

hem-tool SHALL document the device's key types from **one table in
hem-tool-core**: `keys gen -h` lists every type firmware 1.3.x creates -
the 24 of `SECP256R1/384R1/521R1/256K1`, `ED25519/448`, `CURVE25519/448`,
`AES128/192/256`, `SHA2-256/384/512`, `SHA3-256/384/512`, `SHA1`,
`MLKEM512/768/1024`, `MLDSA44/65/87` - and the local command `keys types
[TYPE]` explains each one.

- **Per type** the table holds: the device type string; the family; the
  purpose group - *sign* (ExDSA: NIST-P/K, Ed25519, Ed448), *key
  agreement* (ECDH: NIST-P/K, X25519, X448; Ed25519 also as X25519),
  *encrypt / wrap* (AES; AES256 also ChaCha20-Poly1305), *MAC / KDF*
  (HMAC-SHA2 - the `kdf` keys - and HMAC-SHA3), *OTP seed* (SHA1, usable
  only by `otp code` / `otp verify`), *KEM* (ML-KEM; with X25519 the
  X-Wing pair), *PQC signature* (ML-DSA); the public-key size and the
  exact signature size from the classifier where the family has them
  (ECDSA raw `r || s` 64 / 96 / 132 / 64, Ed25519 64, Ed448 114, ML-DSA
  2420 / 3309 / 4627); the modes the type takes (`ECDH_RAW` on NIST-P/K,
  X25519 / X448, Ed25519; `HPKE` on P-256 / P-384 / P-521, X25519 /
  X448, ML-KEM); the tool's `--mode` default (`ECDH,ExDSA` for the four
  NIST-P/K types: a NIST key created without a mode has no usage flag on
  firmware 1.3.x, REQ-TOOL-009); and a one-line hint of the matching
  hem-tool commands (`sign`, `verify`, `keys pub`, `ecdh`, `cipher`,
  `mac`, `hpke`, `xwing`, `kdf`, `otp`).
- `keys types` prints the whole table (one block per group); `keys types
  TYPE` one entry; auth class **none** - no traffic, works offline and
  before the SDK init (REQ-TOOL-024); an unknown `TYPE` -> exit 2 naming
  it and listing the 24 valid names.
- `keys gen -h` lists the 24 types grouped by purpose and the six modes,
  and points at `keys types`; `TYPE` stays verbatim on the wire
  (REQ-TOOL-009).
- **Checked, not trusted:** a unit test classifies every row with the
  device library's type classifier and asserts a known family, that the
  24 rows cover each creatable family exactly once, that each row's
  sign / agree / symmetric facts agree with the classifier's signature
  and public-key sizes, and that every row's name appears in the rendered
  `keys gen` help.
- Top-level help: `keys types` keeps its one line under the
  no-credentials group (REQ-TOOL-020).

**Rationale:** the user's request of 2026-10-10: an operator should not
need the firmware vocabulary to use `keys gen`. Firmware 1.3.x adds the
OTP seed type and two modes that decide what a key can do (`HPKE` makes a
key that only `hpke open` can use), and SDK 2.0 reports signatures in
their exact raw sizes; the table is where an operator learns which key a
2.0 command needs. The classifier check keeps the prose from drifting
from the code.

**Acceptance criteria:**
- [ ] Unit (test_keytypes on SDK 2.0; the flag-set strings of the SDK's
      tests/unit/test_keytype.c `test_fw131_flag_sets`): the table has
      exactly 24 rows, each classifies to a distinct known family, `SHA1`
      to the HMAC-SHA1 family; the signature sizes printed are the
      classifier's `sig_len` (64 for SECP256R1, 3309 for MLDSA65) and no
      row prints a DER size; every row's name appears in `keys gen -h` and
      `keys types`.
- [ ] Unit: `keys types SHA1` names `otp code` / `otp derive`; `keys types
      CURVE25519` names `ECDH_RAW`, `HPKE`, `hpke` and `xwing`; `keys
      types SECP256R1` names the `ECDH,ExDSA` default and "no usage flag";
      no output mentions `random --kid`.
- [ ] Unit: `keys types NOPE` -> exit 2, stdout empty, stderr lists the 24
      names.
- [ ] Offline smoke (`tool_startup_cli`): `keys types` runs without
      `EHEM_URL`, without a passphrase and under a forced crypto-library
      mismatch.
- [x] (rev 1-3 record) test_keytypes (23 rows, firmware 1.2.2 families,
      the DER signature sizes of SDK 1.x) and the offline smoke,
      2026-10-13; re-run on SDK 2.0 is part of the rev 4 rework.
