---
id: REQ-TOOL-034
title: Device policy at initialisation - the policy set and init-device --policy
status: draft
priority: should
revision: 1   # 2026-12-05: drafted for hem-tool 2.0 (SDK 2.0.0-rc1); critique pass the same day: the wizard questions left to REQ-TOOL-028 (no duplication, no depends_on cycle), the raw-ECDH warning on the success output, language-neutral wording
source: user decision 2026-12-05 (scope "Everything bound": "init-device/init-wizard --policy (EHEM_POLICY_*)"); encedo-hem-c-api 2.0.0-rc1 include/ehem/auth.h ehem_init_params.policy ("SET ONCE here and read-only afterwards - only a wipe and a new init change it"; an unknown bit is EHEM_ERR_ARG before any I/O), include/ehem/system.h EHEM_POLICY_RAW_ECDH_ENABLED / _PUBKEY_IN_SEARCH / _PUBKEY_IN_LIST and ehem_config_info.has_policy / policy (the device's names "raw_ecdh_enabled", "pubkey_in_search", "pubkey_in_list"), docs/API-GUIDE.md row "ehem_ecdh() raw output policy"
depends_on: ["REQ-TOOL-021"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#3-the-cli"]
---

# Device policy at initialisation - the policy set and init-device --policy

hem-tool's device initialisation SHALL let the operator choose the
device policy set from the three policies below - `init-device` through
`--policy LIST` (`init-wizard` asks for the same set, REQ-TOOL-028) - and
send exactly the chosen policies with the initialisation, none when
nothing was chosen.

- **The policies** (the device's own names, the names the device
  reports back in its configuration - `hem-tool config`, REQ-TOOL-054):
  - `raw_ecdh_enabled` - an ECDH without a hash algorithm returns the raw
    shared secret on EVERY ECDH key (without it only keys created with
    mode `ECDH_RAW` do; the others are refused). Weakens key isolation:
    the help says so;
  - `pubkey_in_search` - an authenticated key search may return the
    public keys;
  - `pubkey_in_list` - the key list may return the public keys (what
    `keys list --pubkey` needs, REQ-TOOL-036).
- **`init-device --policy LIST`:** `LIST` is `none` or one or more of the
  three names joined by commas, each at most once, case-sensitive, no
  blanks. Absent = `none`. An unknown name, a repeat, an empty element or
  `none` combined with a name -> exit 2 with the valid names printed and
  no request sent. The "initialising ..." line and the success output
  print the policy set (`policy: none` or the names in the device's
  order); with `raw_ecdh_enabled` in the set the success output adds one
  `warning:` line on stderr that every ECDH key of this device now
  returns its raw shared secret (weaker key isolation).
- **Irreversible until a wipe:** the help says the set is fixed at
  initialisation; only `wipe-device` and a new initialisation change it.
- **Default none** - every policy off; the most restrictive device.

**Rationale:** firmware 1.3.x introduced three device policies that can
only be set in the initialisation request. Without them, a device
initialised by hem-tool can never list public keys or return raw ECDH
secrets for ordinary ECDH keys, and the only way to get them later would
be a wipe. The device's names are used verbatim so the flag, the
wizard, `hem-tool config` and the Encedo documentation share one
vocabulary, and so a CI matrix can pass them as they are.

**Acceptance criteria:**
- [ ] Unit (fake transport, the init POST body checks of the SDK's
      tests/unit/test_init.c `test_init_policy`): `--policy
      raw_ecdh_enabled,pubkey_in_search,pubkey_in_list` puts
      `cfg.policy` = `["raw_ecdh_enabled","pubkey_in_search",
      "pubkey_in_list"]` into the init JWT; `--policy pubkey_in_list` a
      one-element array; no `--policy` and `--policy none` no
      `cfg.policy` member.
- [ ] Unit: `--policy foo`, `--policy pubkey_in_list,pubkey_in_list`,
      `--policy ""`, `--policy none,pubkey_in_list`, `--policy
      "pubkey_in_list, raw_ecdh_enabled"` -> exit 2, zero requests, the
      three valid names in the message.
- [ ] Unit: the success output contains `policy: pubkey_in_list` (or
      `policy: none`); with `raw_ecdh_enabled` in the set stderr carries
      exactly one `warning:` line naming the raw shared secret, without it
      none.
- [ ] Registry: `--policy` documented in init-device's help with the three
      names, the default `none`, the raw-ECDH warning and "set once".
- [ ] Live (virtual HEM, the live job's policy matrix): the module
      initialised with `--policy none` and with all three; `keys list
      --pubkey` shows public keys only on the second (REQ-TOOL-036).
- [ ] Attended (physical device on firmware 1.3.x, a disposable
      initialisation): `init-device --policy pubkey_in_list`, then `keys
      list --pubkey` shows public keys; recorded here.
