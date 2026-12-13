---
id: REQ-TOOL-005
title: Protected-key classification policy (system records by type, pairings by descr, the legacy labels)
status: draft
priority: must
revision: 3   # 2026-12-05: hem-tool 2.0 (SDK 2.0.0-rc1, firmware 1.3.x) - the classification also by type (GENERIC_DER system records: the TLS key and certificate, the attestation key and certificate) and by descr (EXTAID pairing records); critique pass the same day: the rituals referenced, not restated; meaning change -> draft, section 6.2 impact (keys list / rm / update, ext list) to run before approval. Rev 2 = 2026-10-27 (STEP-T1-010): moved from encedo-hem-c-api at 1.2.0, text unchanged. Rev 1 = approved 2026-07-16 (label only)
source: user decision 2026-12-05 (scope "Everything bound": "paired phones and the attestation key protected by type/descr as well as by label"); user decision 2026-07-15 (disposable device EXCEPT TLS material and paired authenticators); encedo-hem-c-api 2.0.0-rc1 include/ehem/keymgmt.h - ehem_key_delete ("firmware 1.3.x deletes a record of ANY type with that KID - user keys, imported public keys, the TLS key and certificate, the attestation key, a paired authenticator's EXTAID record (which unpairs it)"), the flag-set type form ("ATT,PKEY,GENERIC_DER", "CERT,GENERIC_DER", "ECDH,CURVE25519" for a pairing record), EHEM_KEY_ROLE_GENERIC_DER, the reserved "EXTAID" descr prefix; encedo-hem-python-api wipe_keys.py (_PROTECTED_LABELS / _PROTECTED_LABEL_SUBSTRINGS - the origin of the label rule); ARCHITECTURE.md section 3 (protected-key policy)
depends_on: []
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#3-the-cli"]
---

# Protected-key classification policy (system records by type, pairings by descr, the legacy labels)

hem-tool SHALL classify a key as **protected** exactly when at least one
of these holds, and every other key as unprotected:

1. **its type marks a device system record** - the device's type string
   carries the `GENERIC_DER` role, or classifies as the certificate or
   DER private-key family (on firmware 1.3.x: `PKEY,GENERIC_DER` /
   `ATT,PKEY,GENERIC_DER` - the TLS key and the attestation key -, and
   `CERT,GENERIC_DER` - the TLS and attestation certificates);
2. **its descr marks a paired authenticator** - the first 6 bytes of the
   descr are the ASCII `EXTAID`, the record the device creates for each
   paired phone (and that unpairs it when deleted);
3. **its label is a legacy protected label** - exactly `TLS PrivateKey`
   or `TLS Certificate`, or containing `(Android)` or `(iPhone)`
   case-insensitively (the `wipe_keys.py` rule, kept for the labels the
   device and the phone app use).

- **One classifier** takes the label, the type string and the descr of a
  key and is the only place these rules live; it is the one used by
  `keys list` (REQ-TOOL-004), `keys rm` (REQ-TOOL-006), `keys update`
  (REQ-TOOL-011) and `ext list` (REQ-TOOL-016), which own what each does
  with a protected key.
- **Not protected by type alone:** `ATT` (generated inside the device),
  `PKEY`, `ECDH`, `ExDSA`, `PQC` and the algorithm families - user keys
  carry them too. Only the `GENERIC_DER` records and the `EXTAID` descr
  are system-owned.
- **A protected key without a label** (a record the device stores
  unlabelled) cannot be named exactly, so `keys rm` cannot remove it;
  the listing still shows it marked. This is intended.
- The classification is tool policy, not SDK behaviour: the SDK's
  delete binding deletes any record it is given.

**Rationale:** firmware 1.3.x deletes a record of any type, so `keys rm
--all` without this rule could remove the attestation key (the
device's own key, which the user cannot recreate; whether `tls-recover`
depends on this record is to be verified on hardware), the TLS
material (the device becomes unreachable over HTTPS) or a pairing (phone
login breaks). On 1.3.x these records are recognisable by what the
device itself says about them - the `GENERIC_DER` type and the reserved
`EXTAID` descr - independent of labels that the firmware, a re-pairing
or a rename may change; the attestation key's label is not known to
hem-tool at all. The label rule stays because it costs nothing and covers
the phone-app labels the users know. Rev 1-2 chose "label only"
deliberately (an algorithm cannot tell user keys from system keys); the
role and descr markers are not algorithms, so that argument still holds
for everything this revision leaves unprotected.

**Acceptance criteria:**
- [ ] Table-driven unit test over the classifier (label, type, descr):
      the rev 2 label rows unchanged (exact TLS labels, near-misses
      unprotected, `(Android)` / `(iPhone)` any case any position);
      `PKEY,GENERIC_DER`, `ATT,PKEY,GENERIC_DER`, `CERT,GENERIC_DER` with
      an ordinary label -> protected; `ECDH,CURVE25519` with descr
      `EXTAID` + 32 pid bytes and an ordinary label -> protected; descr
      `EXTAI` (5 bytes), `xEXTAID...`, `extaid...` -> not protected by
      descr; `ATT,PKEY,ExDSA,ED25519`, `ATT,PKEY,PQC,MLKEM768`,
      `ATT,AES256`, `ATT,SHA1` with ordinary labels -> unprotected; NULL
      label / type / descr handled.
- [ ] One classifier used by `keys list`, `keys rm`, `keys update` and
      `ext list`; the rule constants (`GENERIC_DER`, `EXTAID`, the
      labels) appear only there in production code (grep).
- [ ] Unit (fake transport, list pages in the firmware 1.3.x shape of the
      SDK's tests/unit/test_keymgmt.c list fixtures): `keys rm --all
      --yes` over a repository with an `ATT,PKEY,GENERIC_DER` record, a
      `CERT,GENERIC_DER` record, an `EXTAID` record and two user keys
      deletes the two user keys only; `keys list` marks three keys
      `[PROTECTED]`.
- [ ] Live (virtual HEM, firmware `v1.3.1-sim`): `keys list` on the
      freshly initialised module shows which system records exist and
      their type strings and labels; the system records are marked
      `[PROTECTED]`; `keys rm --label-prefix EHEMTEST` leaves them; the
      observed type strings and labels are recorded here (the SDK never
      touched these records live - FW-1.3.1-DIFFERENCES.md row
      `keymgmt/update` on the GENERIC_DER system records).
- [ ] Attended (physical device on firmware 1.3.x with TLS restored and a
      paired phone): `keys list` marks the TLS key, the TLS certificate,
      the attestation key / certificate and the phone's record; their
      type strings and labels are recorded here.
