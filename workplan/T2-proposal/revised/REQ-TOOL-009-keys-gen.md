---
id: REQ-TOOL-009
title: hem-tool keys gen - generate a key on the device (24 types, six usage modes)
status: draft
priority: should
revision: 4   # 2026-12-05: hem-tool 2.0 (SDK 2.0.0-rc1, firmware 1.3.x) - the six mode literals (ECDH_RAW, ECDH_RAW,ExDSA, HPKE added), the SHA1 type (24 creatable types), label 1..64 and descr <= 128 bytes checked before sending, the NIST default re-founded ("no usage flag" instead of "ECDH-only"), a device 400 stays exit 1 (REQ-TOOL-037), a full key storage is exit 16 (REQ-TOOL-032). Meaning change -> draft, section 6.2 impact to run before approval. Rev 3 = 2026-10-27 (STEP-T1-010): moved from encedo-hem-c-api at 1.2.0, text unchanged. Rev 2 = note 2026-10-12 (keys gen -h lists every creatable type, REQ-TOOL-027)
source: user decision 2026-07-16 (M5 decomposition: add hem-tool keys gen); user decision 2026-12-05 (scope "Everything bound": "keys gen with the new modes (ECDH_RAW, HPKE, ...) and the SHA1 type"); encedo-hem-c-api 2.0.0-rc1 include/ehem/keymgmt.h ehem_key_create_params (the 24 type names; the six mode literals and their effect per type - "SECP*: exactly the mode's flags, and NONE without a mode"; "HPKE" for P-256 / P-384 / P-521, CURVE25519 / 448 and ML-KEM; ECDH_RAW = the raw ECDH secret without the device policy; the device ignores an empty or over-16-character mode), EHEM_KEY_LABEL_MAX 64, EHEM_KEY_DESCR_MAX 128, the reserved "EXTAID" descr, ehem_key_create statuses (400 unknown type / mode -> ARG; 409 storage full -> STATE); docs/API-GUIDE.md "Migrating from 1.x" row "ehem_key_create() modes"; moved from encedo-hem-c-api (requirements/REQ-TOOL-009-keys-gen.md at v1.2.0) by user decision 2026-10-27
depends_on: ["REQ-TOOL-001", "REQ-KEY-005", "REQ-KEY-006", "REQ-TOOL-031", "REQ-TOOL-032", "REQ-TOOL-033", "REQ-TOOL-037"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#3-the-cli"]
---

# hem-tool keys gen - generate a key on the device (24 types, six usage modes)

hem-tool SHALL provide a `keys gen TYPE --label LABEL [--mode MODE]
[--descr STR]` subcommand that has the device generate a key of TYPE with
the given label, usage mode and descr, and prints the new KID (32 hex
characters) on stdout.

- **`TYPE`** is passed verbatim (no tool-side allowlist; the device
  decides, an unknown type is its 400 -> exit 1). The per-command help
  lists the 24 creatable types grouped by purpose and points at `keys
  types` (REQ-TOOL-027): `SECP256R1/384R1/521R1/256K1`, `ED25519/448`,
  `CURVE25519/448`, `MLKEM512/768/1024`, `MLDSA44/65/87`, `AES128/192/256`,
  `SHA2-256/384/512`, `SHA3-256/384/512` and `SHA1` (a 20-byte HOTP /
  TOTP seed known only to the device, usable only by `otp code` / `otp
  verify` - a seed a peer can reproduce comes from `otp derive`).
- **`--label LABEL`** - required; 1..64 bytes of printable ASCII (0x20 ..
  0x7E). **`--descr STR`** - optional; the argument's bytes, at most 128,
  not starting with `EXTAID` (reserved for the paired-authenticator
  records the device creates). Both are checked before any request
  (exit 2).
- **`--mode MODE`** - one of the six device literals, matched exactly
  (else exit 2, nothing sent): `ECDH`, `ExDSA`, `ECDH,ExDSA`,
  `ECDH_RAW`, `ECDH_RAW,ExDSA`, `HPKE`. Their effect (help text):
  `ExDSA` signs; `ECDH` agrees; `ECDH_RAW` agrees and may return the raw
  shared secret even without the device's `raw_ecdh_enabled` policy
  (REQ-TOOL-034); `HPKE` makes an HPKE-only key pair (no ECDH, no ExDSA;
  usable by `hpke open` only) and is valid for SECP256R1/384R1/521R1,
  CURVE25519/448 and MLKEM512/768/1024. A literal the type does not take
  is the device's 400 -> exit 1.
- **Tool default for the NIST types** (`SECP256R1/384R1/521R1/256K1`):
  without `--mode` the tool sends `ECDH,ExDSA` and prints a note -
  firmware 1.3.x gives a NIST key created without a mode no usage flag
  at all (it can neither sign nor agree). For every other type an
  omitted `--mode` sends none (CURVE* always agree, ED25519 always signs,
  ED448 / ML-DSA / the symmetric types ignore the mode).
- **Auth:** any bearer; one scope, `keymgmt:gen` - one login or one push
  (REQ-TOOL-033). HTTPS only (an `http://` URL is exit 2, nothing sent).
- **Exit codes:** 0 created (KID on stdout); 2 usage, nothing sent (no
  TYPE or `--label`, a label or descr outside the limits, a reserved
  descr, a mode that is not one of the six literals, an `http://` URL);
  1 runtime (the device's 400 - an unknown type, a mode the type does
  not take - REQ-TOOL-037; 406; 500 "the key may already be stored -
  check keys list"); 16 the device's 409 - with the line `the key storage
  is full - delete keys and reclaim the space (hem-tool defrag)` when
  that is the cause (REQ-TOOL-032); the common 13 / 14 / 15.

**Rationale:** user decision at M5 decomposition (2026-07-16): with `keys
gen` the tool covers the key lifecycle. Firmware 1.3.x adds the SHA1 OTP
seed type and three usage modes (`ECDH_RAW`, `ECDH_RAW,ExDSA`, `HPKE`)
that the new `hpke`, `xwing` and `otp` commands need; the user's scope
decision of 2026-12-05 binds them. The tool keeps a mode allowlist (the
device would silently ignore a malformed mode and create a key without
the intended flags) but no type allowlist (the device's 400 names an
unknown type). The NIST default stays, on a stronger reason than in 1.x:
a NIST key without a mode is now unusable rather than agree-only.

**Acceptance criteria:**
- [ ] Unit (fake transport; the bodies of the SDK's
      tests/unit/test_keymgmt.c `test_create_full_body` and
      `test_create_raw_mode_and_sha1_body`): each of the six modes is sent
      verbatim; `keys gen SHA1 --label L` sends `{"type":"SHA1","label":"L"}`
      (no mode); a NIST type without `--mode` sends
      `"mode":"ECDH,ExDSA"` with a stderr note naming "no usage flag";
      `--descr` is sent base64-encoded; the KID of the reply is printed.
- [ ] Unit: `--mode HPKE,ECDH`, `--mode ecdh`, `--mode ""`, a 65-byte label
      (`test_create_label_too_long`), a label with a byte 0x7F, a 129-byte
      descr, `--descr EXTAIDx` (`test_create_extaid_reserved`), no
      `--label`, an `http://` URL -> exit 2 with zero transport calls; a
      64-byte label and a 128-byte descr are sent
      (`test_create_label_max_ok`, `test_create_descr_max_ok`).
- [ ] Unit (`test_create_400_arg`, `test_create_406_device`,
      `test_create_409_full`): 400 -> exit 1 (not 2) with "rejected"; 406
      -> 1; 409 -> 16 with the storage-full line.
- [ ] Unit: `--mobile` sends one `ext/request` with the scope
      `keymgmt:gen`.
- [ ] Registry: `keys gen -h` lists the 24 types and the six modes with
      their effect, and the HPKE-capable types (test_registry).
- [ ] Live (virtual HEM, `EHEMTEST` keys): `keys gen SHA1`, `keys gen
      CURVE25519 --mode HPKE`, `keys gen SECP256R1 --mode ECDH_RAW,ExDSA`
      and `keys gen MLKEM768 --mode HPKE` exit 0; `keys pub` of each shows
      the flag set (`HPKE`, `ECDH_RAW`); `keys gen ED448 --mode HPKE` ->
      exit 1; `keys gen NOSUCHTYPE` -> exit 1; the keys are removed after.
- [x] (rev 3 record, firmware 1.2.2) Live M5 STEP-M5-030, 2026-07-17:
      ED25519 and SECP256R1 keys created (the NIST note printed), listed,
      signed and removed; re-run on SDK 2.0 is part of the rev 4 rework.
