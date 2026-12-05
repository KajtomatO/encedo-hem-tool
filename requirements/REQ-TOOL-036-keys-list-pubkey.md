---
id: REQ-TOOL-036
title: keys list --pubkey - every key's public key in the inventory
status: draft
priority: should
revision: 1   # 2026-12-05: drafted for hem-tool 2.0 (SDK 2.0.0-rc1)
source: user decision 2026-12-05 (scope "Everything bound": "keys list --pubkey"); encedo-hem-c-api 2.0.0-rc1 include/ehem/keymgmt.h EHEM_KEY_LIST_PUBKEY, ehem_key_list_all(ctx, flags, out), ehem_key_entry.pubkey / pubkey_len ("present only when the call asked for it AND the device's policy allows it ... NULL / 0 otherwise: symmetric keys never carry one, nor do GENERIC_DER records"; without the policy "the call returns EHEM_OK with every entry's pubkey NULL / 0 - the SDK does not probe the policy"; the PQC page cut handled by the walk), docs/FW-1.3.1-DIFFERENCES.md rows "GET /api/keymgmt/list/{offset}/{limit}/pubkey"
depends_on: ["REQ-TOOL-004", "REQ-TOOL-034"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#3-the-cli"]
---

# keys list --pubkey - every key's public key in the inventory

`hem-tool keys list --pubkey` SHALL list the key repository as `keys
list` does (REQ-TOOL-004) and print, under each key the device returned
a public key for, that key in standard base64 on its own indented line,
and say on stderr - still exiting 0 - when the listing contains
keys that could carry a public key but the device returned none.

- **Output** (stdout; the `keys list` lines unchanged):
  ```
    <kid>  '<label>'  (<type>)[  [PROTECTED]]
        pubkey: <base64>
  ```
  and the summary `N key(s), P protected, K with a public key`.
  Formats are the SDK's (`keys pub` documents them per type): compressed
  or raw points for the curves, the encoded ML-KEM / ML-DSA keys (up to
  2592 bytes - one line, no wrapping).
- **No public key** - symmetric keys, `SHA1` OTP seeds, the
  `GENERIC_DER` system records (read those with `keys pub`): no
  `pubkey:` line, as the device sends none.
- **The policy notice:** the device sends public keys only with its
  `pubkey_in_list` policy, which is set once at initialisation
  (REQ-TOOL-034) and otherwise answers the plain list. When at least one
  listed key has an asymmetric type that is not a `GENERIC_DER` record
  and no entry carries a public key, hem-tool prints `note: the device
  returned no public keys - its pubkey_in_list policy is off (set only
  at initialisation: init-device --policy pubkey_in_list)`. No extra
  request and no extra scope are spent on reading the policy.
- **Same command otherwise:** read-only, scope `keymgmt:list` (one push
  under `--mobile`, REQ-TOOL-033), the protected marking (REQ-TOOL-005),
  the exit codes of `keys list`.

**Rationale:** firmware 1.3.0 added the public-key form of the list, so a
consumer can export every public key in one walk instead of one `keys
pub` round trip per key (on the slow device, a large saving). Whether the
device answers it is the device's policy, which the SDK deliberately
does not probe; a silent empty column would look like a tool bug, hence
the note, derived from data the list already returned.

**Acceptance criteria:**
- [ ] Unit (fake transport, the request path of the SDK's
      tests/unit/test_keymgmt.c `test_list_pubkey_path` and the entry
      shapes of `test_list_pubkey_entry_decode`): `keys list --pubkey`
      requests `/api/keymgmt/list/0/<n>/pubkey`; a page with a
      `ATT,PKEY,ECDH,ExDSA,SECP256R1` key (33-byte point), an
      `ATT,PKEY,PQC,MLKEM768` key (1184 bytes), an `ATT,AES256` key and a
      `CERT,GENERIC_DER` record prints two `pubkey:` lines with the
      base64 of the scripted bytes, none for the AES key and the
      certificate, and `4 key(s), 1 protected, 2 with a public key`.
- [ ] Unit: the same keys answered without any `pubkey` member -> no
      `pubkey:` line, the stderr note, exit 0; a repository of AES keys
      only -> no note.
- [ ] Unit: the PQC page cut (a page ending after 3 ML-KEM keys, the
      shape of `test_list_all_pubkey_pqc_cut`) lists every key once.
- [ ] Unit: plain `keys list` still requests `/api/keymgmt/list/...`
      without `/pubkey` and prints no `pubkey:` line.
- [ ] Registry: `--pubkey` in `keys list`'s options, naming the
      `pubkey_in_list` policy.
- [ ] Live (virtual HEM, the live job's two policy legs): with
      `pubkey_in_list` the generated Ed25519 / P-256 / ML-KEM test keys
      show `pubkey:` lines equal to `keys pub --raw`'s bytes (base64); with
      no policy the note appears and the exit code is 0.
