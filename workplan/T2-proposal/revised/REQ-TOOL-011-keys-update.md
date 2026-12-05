---
id: REQ-TOOL-011
title: hem-tool keys update - change a key's label and / or descr, protected keys guarded, read-only records refused
status: draft
priority: should
revision: 4   # 2026-12-05: hem-tool 2.0 (SDK 2.0.0-rc1, firmware 1.3.x) - each field changes on its own (no re-sent descr), --label optional (a descr-only update), --descr "" removes, the record read with one get (scope set keymgmt:use:<KID> keymgmt:upd, one acquisition - REQ-TOOL-033), the REQ-TOOL-005 rev 3 classifier on label / type / descr, the read-only system records and a pairing's descr withheld with exit 16 (REQ-TOOL-032). Meaning change -> draft, section 6.2 impact to run before approval. Rev 3 = 2026-10-27 (STEP-T1-010): moved from encedo-hem-c-api at 1.2.0, text unchanged. Rev 2 = the preserve-descr behaviour (REQ-KEY-007 whole-record finding on firmware 1.2.2)
source: user decision 2026-07-17 (M7 decomposition tool set); user decision 2026-12-05 (hem-tool 2.0 on firmware 1.3.x; "paired phones and the attestation key protected by type/descr as well as by label"; one --mobile push per command); encedo-hem-c-api 2.0.0-rc1 include/ehem/keymgmt.h ehem_key_update(ctx, kid, label /* NULL = keep */, descr_op, descr, descr_len) and ehem_key_descr_op (KEEP / SET / REMOVE: "firmware 1.3.x updates each field on its own"; "a NULL label with EHEM_KEY_DESCR_KEEP" is refused locally; a SET descr not starting with "EXTAID"; 409 for "a GENERIC_DER system record ... its label and descr are read-only" and for "a paired authenticator's record ... any descr change, EHEM_KEY_DESCR_REMOVE included"; firmware 1.3.1 lists the key at the END after an update), ehem_key_get (label, type, descr; scope keymgmt:use:<kid>), docs/API-GUIDE.md "Migrating from 1.x" row "ehem_key_update() semantics" (DEV-519); REQ-TOOL-005 rev 3; moved from encedo-hem-c-api (requirements/REQ-TOOL-011-keys-update.md at v1.2.0) by user decision 2026-10-27
depends_on: ["REQ-KEY-007", "REQ-TOOL-005", "REQ-TOOL-031", "REQ-TOOL-032", "REQ-TOOL-033", "REQ-TOOL-037"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#3-the-cli"]
---

# hem-tool keys update - change a key's label and / or descr

`hem-tool keys update KID [--label LABEL] [--descr STR]` SHALL change
only the given fields of the key KID - the label to LABEL, the descr to
the bytes of STR, or removing the descr for `--descr ""` - after reading
the key's record and applying the protected-key guard, and leave every
field it was not given as stored.

- **At least one** of `--label` / `--descr` (else exit 2, nothing sent).
  `--label`: 1..64 printable ASCII bytes; `--descr`: at most 128 bytes, not
  starting with `EXTAID`. Checked before any request (exit 2).
- **One read, one write, one acquisition:** the tool reads the record
  with one get and writes with one update, on one bearer for the set
  `keymgmt:use:<KID> keymgmt:upd` (REQ-TOOL-033); 404 on the get -> exit
  1 naming the KID, nothing written.
- **Read-only records - withheld, exit 16** (REQ-TOOL-032): a device
  system record (its type carries `GENERIC_DER`: the TLS key and
  certificate, the attestation key and certificate) - "read-only system
  record"; a `--descr` (a removal included) on a paired authenticator's
  record (descr `EXTAID...`) - "a pairing's descr is read-only; unpair
  with hem-tool keys rm". No update request is sent.
- **Protected-key guard** (the REQ-TOOL-005 classifier on the record's
  current label, type and descr): changing a protected key that is not
  withheld above - in practice renaming a paired phone - needs the
  interactive literal `YES` for this key; `--yes` does not replace it; a
  refusal or end of input exits 0 with "skipped" (the `keys rm`
  convention), nothing written.
- **Renaming to a protected-looking label** (the label rule of
  REQ-TOOL-005) is allowed and warned on stderr: the key becomes
  protected for later bulk operations.
- **Output:** one stderr line naming what changed; a note that firmware
  1.3.x lists an updated key at the end of `keys list`.
- **Exit codes:** 0 updated or skipped; 2 usage, nothing sent; 1 runtime
  (404 naming the KID, the device's 400 - REQ-TOOL-037 -, 406); 16 a
  withheld read-only record or the device's 409; the common 13 / 14 / 15.
  HTTPS only (an `http://` URL is exit 2, nothing sent).

**Rationale:** living documentation of the update binding and the first
metadata-mutating tool path. Firmware 1.3.x changes each field on its own,
so the 1.x workaround - re-sending the stored descr because the firmware
cleared an omitted one - is obsolete, and a descr-only update becomes
possible. Reading the record with a get (rather than walking the whole
list) costs one request and gives the label, type and descr the
classifier needs. The device refuses changes to its system records and a
pairing's descr; the tool can see both in the record, so it says so
before sending instead of after a 409. Without the guard, a one-line
rename could disarm the protection `keys rm` relies on.

**Acceptance criteria:**
- [ ] Unit (fake transport; bodies of the SDK's tests/unit/test_keymgmt.c
      `test_update_label_only`, `test_update_descr_only`,
      `test_update_descr_remove`, `test_update_label_and_descr`): `--label
      L` sends `{"kid":K,"label":"L"}` (no descr member); `--descr d`
      `{"kid":K,"descr":"ZA=="}`; `--descr ""` `{"kid":K,"descr":""}`;
      both fields together; each after exactly one `keymgmt/get`.
- [ ] Unit: one token acquisition whose scope claim is
      `["keymgmt:use:<KID>","keymgmt:upd"]` (with `--mobile`: one
      `ext/request`).
- [ ] Unit: no field, a 65-byte label, a 129-byte descr, `--descr EXTAIDx`
      -> exit 2 with zero transport calls.
- [ ] Unit: a get returning `"type":"CERT,GENERIC_DER"` -> exit 16, no
      update request; a get with descr `EXTAID` + 32 bytes and `--descr x`
      -> exit 16, no update; the same record with `--label "Phone 2"` ->
      the `YES` question; `YES` -> the update with `{"kid":K,"label":"Phone 2"}`;
      `no` / end of input -> exit 0 "skipped", no update; `--yes` does not
      skip the question.
- [ ] Unit: renaming an unprotected key to `My (iPhone)` prints the
      warning and updates.
- [ ] Unit (`test_update_404_not_found_406_device`, `test_update_409_state`,
      `test_update_400_arg_403_scope`): 404 on the get -> 1 naming the KID;
      400 on the update -> 1 (not 2); 406 -> 1; 409 -> 16.
- [ ] Live (virtual HEM, an `EHEMTEST` key): `--label` then `--descr x`
      then `--descr ""` each exit 0 and `keys pub` shows the result
      (label kept on the descr-only update); a GENERIC_DER system record of
      the fresh module (if one exists - REQ-TOOL-005's live record) -> exit
      16 with no update sent.
- [x] (rev 2-3 record, firmware 1.2.2) tests/unit/test_tool_m7.c and the
      live demo of 2026-07-18 (rename with and without `--descr`, the
      protected `YES` ritual); re-run on SDK 2.0 is part of the rev 4
      rework - the preserve-descr cases are dropped.
