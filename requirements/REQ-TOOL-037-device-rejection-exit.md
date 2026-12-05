---
id: REQ-TOOL-037
title: A device rejection (HTTP 400) stays exit 1; only a refusal before any request is the usage exit 2
status: draft
priority: must
revision: 1   # 2026-12-05: drafted for hem-tool 2.0 (SDK 2.0.0-rc1); critique pass the same day: one classification rule, language-neutral, the C-only grep criterion moved to the C notes
source: user decision 2026-12-05 ("a device 400 keeps exit 1"); encedo-hem-c-api 2.0.0-rc1 docs/API-GUIDE.md "Error model" (400 / 413 / 418 -> EHEM_ERR_ARG with http_status, where 1.x gave EHEM_ERR_DEVICE; the SDK's own argument and scope-grammar refusals are EHEM_ERR_ARG with http_status 0 and no I/O) and its note "encedo-hem-tool maps EHEM_ERR_ARG to its usage exit code until it refines by http_status", SDK REQ-API-013
depends_on: ["REQ-TOOL-030"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#3-the-cli"]
---

# A device rejection (HTTP 400) stays exit 1; only a refusal before any request is the usage exit 2

hem-tool SHALL classify an argument refusal as the usage error (exit 2)
only when no request for that operation was sent - checks made before
any request, by the tool or its device library - so that a request the
device rejected as invalid (HTTP 400, 413, 418) is a failure (exit 1)
unless the command's own exit codes name that rejection.

- **Per-command codes that name a device rejection keep it:**
  `init-device` / `init-wizard` **5** "the configuration was rejected by
  the device (400)" (REQ-TOOL-021).
- **The message** keeps the device library's detail (it names the
  field, the scope or the status: firmware 1.3.x error bodies are empty)
  and, for a 400, says the device rejected the request.
- **Examples:** `keys gen FOO` (the device's 400 for an unknown type) ->
  1; `sign` with an algorithm that does not fit the key (400) -> 1; `keys
  gen --label` longer than 64 bytes (refused by the SDK, nothing sent) ->
  2; `logs get 1234` (not 8 hex digits, refused before sending) -> 2; an
  `ext login --scope` that breaks the firmware's scope grammar (refused
  before the push) -> 2; a key or crypto command against an `http://`
  URL (refused before sending) -> 2.

**Rationale:** SDK 2.0 maps the device's 400 to `EHEM_ERR_ARG`, the code
the SDK also uses for its own pre-I/O argument checks; in 1.x a 400 was a
device error. hem-tool's commands mapped `EHEM_ERR_ARG` to exit 2, so
without this rule every "device rejected it" would silently become a
usage error - an exit-code change scripts would see. The SDK's
`http_status` (0 = nothing sent) separates the two cases. Exit 2 stays
reserved for "the invocation itself is wrong", which the user can fix
without looking at the device.

**Acceptance criteria:**
- [ ] Unit (fake transport, an empty 400 reply - the firmware 1.3.x shape
      in the SDK's tests/unit/test_status_map.c
      `test_device_table_every_status`): `keys gen`, `keys update`, `sign`
      and `logs get` with a scripted 400 exit 1 with "rejected" and the
      status in the message.
- [ ] Unit: the SDK's local refusals exit 2 with zero requests for the
      operation: `logs get 1234`, `keys gen ED25519 --label` of 65
      characters, a key command on an `http://` URL.
- [ ] Unit: `init-device` with a 400 on the init commit still exits 5.
- [ ] The `common` texts of `conformance/exit-codes.json` say "1:
      failure, including a request the device rejected (HTTP 400)" and "2:
      usage error - refused before anything was sent"; the C copy passes
      `conformance_sync`.
