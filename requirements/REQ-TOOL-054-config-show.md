---
id: REQ-TOOL-054
title: hem-tool config - print the device configuration, the device policy included (read-only)
status: draft
priority: should
revision: 1   # 2026-12-05: drafted for hem-tool 2.0.0 (SDK 2.0.0-rc1), OTP + SYSTEM group; critique pass the same day: the dependency on REQ-TOOL-036 dropped
source: user decision 2026-12-05 (scope "Everything bound": init-device / init-wizard --policy, keys list --pubkey); encedo-hem-c-api 2.0.0-rc1 include/ehem/system.h ehem_config_info (policy with EHEM_POLICY_RAW_ECDH_ENABLED / _PUBKEY_IN_SEARCH / _PUBKEY_IN_LIST - "set once at personalisation ... and read-only afterwards"; eid_sign, http_dosprot_mode, http_hsts, iat, uts, genuine_id; devid removed) and ehem_system_config (SDK REQ-SYS-004: GET /api/system/config, scope "system:config", any role; every call mints a single-use device nonce; 409 busy -> EHEM_ERR_STATE)
depends_on: ["REQ-TOOL-032", "REQ-TOOL-033", "REQ-TOOL-034"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#3-the-cli"]
---

# hem-tool config - print the device configuration, the device policy included (read-only)

`hem-tool config` SHALL print the device's configuration as the device
reports it - identity, the device policy set at initialisation, the
option flags and the network / storage settings - and change nothing on
the device.

- **Lines** (stdout, `name: value`, only the members the device sent;
  7-bit ASCII):
  - identity: `hostname`, `user`, `email`, `instanceid` (the device
    identity), `initialised` (`iat` as UTC time), `last update` (`uts`),
    `eid` (X25519 identity key, base64), `eid_sign` (Ed25519 identity key,
    base64 - the key `logs key` proves), `secure element` (`genuine_id`,
    PPA);
  - `policy: none` or the device's names in its order -
    `raw_ecdh_enabled`, `pubkey_in_search`, `pubkey_in_list` - with the
    note `(set at initialisation; only a wipe changes it)`; `policy: (not
    reported)` when the reply has no policy array;
  - options: `trusted time`, `trusted backend`, `allow keysearch`,
    `dnsd`, `hsts` (yes / no), `dos protection` (`off` or `<n> s`);
  - network / storage: `ip`, `origin`, `ctx`, and on a PPA `storage mode`,
    `disk0 size: <n> sectors`, `capacity: <n> sectors`.
- **Not printed:** the user-key change values the device also returns
  (the device library does not surface them).
- **Side effect:** each read makes the device mint a single-use nonce
  for a passphrase change (harmless); the help says "read-only".
- **Auth:** any bearer (passphrase or `--mobile`); one scope,
  `system:config`. Plain `http://` allowed.
- **Exit codes:** 0 printed; 16 busy (409, REQ-TOOL-032); 1 a device /
  protocol failure; 2 / 13 / 14 / 15 as for every command.
- `conformance/exit-codes.json` gains `"config": {}`.

**Rationale:** firmware 1.3.x fixes three device policies at
initialisation (REQ-TOOL-034) and they decide what other commands can do
- `keys list --pubkey` returns nothing without `pubkey_in_list`
(REQ-TOOL-036), raw ECDH needs `raw_ecdh_enabled` - yet no command shows
them; the operator could only learn the policy by trial. The same read
carries the device identity that `wipe-device` shows before its
confirmation and the trust options `init-device` set, so one read-only
page answers "how is this device set up". A read-only `config` leaves
room for a later `config set` without a rename.

**Acceptance criteria:**
- [ ] Unit (fake transport; the reply of the SDK's tests/unit/test_config.c
      `test_config_get_full`): every listed member present in the reply
      appears once on stdout; exactly one acquisition for `system:config`
      and one `GET /api/system/config`; exit 0.
- [ ] Unit (`test_config_policy_variants`): `"policy":[]` -> `policy:
      none`; `["pubkey_in_list"]` -> `policy: pubkey_in_list`; all three
      -> the three names; no `policy` member -> `policy: (not reported)`.
- [ ] Unit (`test_config_get_epa`): an EPA reply prints no storage or
      secure-element line.
- [ ] Unit (`test_config_get_409_state`): 409 -> exit 16.
- [ ] Unit: `--mobile` sends one `ext/request` with scope `system:config`.
- [ ] Registry: one `config` entry in the bearer group (REQ-TOOL-019) with
      a help page that says read-only (REQ-TOOL-020).
- [ ] `conformance/exit-codes.json` lists `config`; the C copy passes
      `conformance_sync`.
- [ ] Live (virtual HEM, the live job's two policy legs): `config` prints
      `policy: none` on the module initialised with `--policy none` and
      the three names on the other.
