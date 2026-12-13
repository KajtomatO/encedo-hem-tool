---
id: REQ-TOOL-068
title: hem-tool refuses a device URL without the https:// or http:// scheme, naming the fix and where http:// is allowed
status: draft
priority: should
revision: 2   # 2026-12-13: drafted from the user's request of the same day (hem-tool: "If passed '--url' does not have https or http, print to user information that one of them is required. Note where http is allowed."); rev 2 (2026-12-13, review): a misspelt http(s) scheme (`http:/`, `https:`, `https//`) is named as such and the `give` line keeps only the host after it; no host -> `give https://<host>` (no guessed host); blanks around the URL refused as such; the 80-column rule covers the fixed lines (the first two echo the URL)
source: user request 2026-12-13 ("If passed '--url' does not have "https" or "http", print to user information that one of them is required. Note where http is alloved."); before it, `hem-tool status --url prod.ence.do` printed only `error: invalid URL or options: EHEM_ERR_ARG` (exit 1) - the SDK's ehem_ctx_create accepts only an http:// or https:// URL with a host; workplan/T2-proposal/DECISIONS-TO-CONFIRM.md item 29 (accepted 2026-12-13: the commands that refuse http://)
depends_on: ["REQ-TOOL-017", "REQ-TOOL-024", "REQ-TOOL-029"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#3-the-cli"]
---

# hem-tool refuses a device URL without the https:// or http:// scheme

When the device URL - from `--url` or `EHEM_URL` (REQ-TOOL-017) - does
not start with `https://` or `http://` followed by a host, hem-tool SHALL
end the run with exit 2 before any request, with a message naming where
the URL came from, that `https://` or `http://` is required, the URL to
give instead, and the commands that take `http://` and what for.

- **What is refused:** a URL without a scheme (`prod.ence.do`), with
  a misspelt `http`/`https` scheme (`http:/prod.ence.do`,
  `https:prod.ence.do`, `https//prod.ence.do`), with another scheme
  (`ftp://prod.ence.do`), with a scheme but no host (`https://`), or
  with blanks (space, tab, CR, LF) around it (`' https://prod.ence.do'`,
  a stray CR in `hem.env`). The check runs once per run, after the SDK initialisation
  check of REQ-TOOL-024 and the URL resolution of REQ-TOOL-017, before the
  first device context is made - nothing is sent.
- **The scheme in any case:** `HTTPS://` and `Http://` are accepted (URI
  schemes are case-insensitive) and used in lower case, so every later
  test of the scheme (the http:// refusal of the key and crypto commands)
  sees it.
- **The message** (stderr): `error: --url prod.ence.do has no scheme -
  https:// or http:// is required` (or `error: EHEM_URL ...`; for a
  misspelt one `... has a misspelt scheme - https:// or http:// is
  required`; for another scheme `... - only https:// or http:// is
  allowed`; for no host `... names no host`; blanks around the URL: the
  URL quoted, a tab, CR or LF in it shown as `\t`, `\r`, `\n`, `... has
  blanks around it`), then `give
  https://prod.ence.do` - the host part kept (after a misspelt or
  another scheme, without the blanks), `give https://<host>` when there
  is no host - never a guessed host, and the run is refused, not
  repaired. A correct URL with only blanks around it gets `give` with
  its own scheme and no http:// note. Otherwise it goes on with where `http://` is
  allowed and what for - a device without its TLS certificate
  (uninitialised, wiped, or HTTPS lost) - as the list of the commands
  that take it, and the list of the commands that need `https://`. Both
  lists come from the one table the http:// refusal of the key and
  crypto commands reads (`keys` but `keys types`, `sign`, `verify`,
  `random`, `ecdh`, `kdf`, `mac`, `cipher`, `hpke`, `xwing`, `otp`, `ext
  list`, and `attest token` with a KID refuse `http://`; every other
  command that talks to a device takes it). Every line after the two
  that echo the URL within 80 columns; all ASCII (REQ-TOOL-029).
- **Not checked:** the commands that need no URL (`keys types`, `help`,
  `--help`, `--version`) - they never read it. No default scheme is
  added to a scheme-less URL.

**Rationale:** the SDK refuses such a URL with `EHEM_ERR_ARG`, which the
tool printed as `invalid URL or options` with exit 1 - a runtime failure
for what is a usage error, and no hint at the fix (user request
2026-12-13). Naming the source tells the user whether to fix the command
line or the environment (`hem.env`). The http:// note matters because
`http://` is right for an uninitialised or wiped device and for
`tls-recover` / `recovery`, and wrong (refused, exit 2) for the key and
crypto commands; deriving the note from the refusal's own table keeps
the two from drifting.

**Acceptance criteria:**
- [ ] Unit (test_registry `test_url_scheme`): `prod.ence.do` from `--url`
      and from `EHEM_URL`, `ftp://prod.ence.do`, `httpbin.org` (a host
      starting with "http") and `://prod.ence.do` -> 2 with the source,
      the reason and `give https://<the host>`; `http:/prod.ence.do`,
      `https:prod.ence.do`, `https//prod.ence.do`, `HTTP:prod.ence.do`,
      `https:://prod.ence.do`, `https:///prod.ence.do` -> 2, `has a
      misspelt scheme`, `give https://prod.ence.do`; `https://` and
      `ftp://` -> 2, `give https://<host>`, no default host named; the
      http:// list (status, checkin, init-device, init-wizard, ...,
      recovery, tls-recover, `attest token (without KID)`) and the
      https:// list (keys, sign, verify, ..., `attest token KID`, `ext
      list`), no `keys types`, every line after the first two within 80
      columns and ASCII; `' https://127.0.0.1:1'` and
      `'HTTP://192.168.7.1\r\n'` -> 2, quoted (the CR LF shown as `\r\n`),
      `has blanks around it`,
      `give` the URL without them (scheme lowered), no http:// note;
      `'  prod.ence.do '` -> 2, quoted, no scheme, `give
      https://prod.ence.do`; `https://prod.ence.do`, `http://192.168.7.1`
      and the default URL -> 0 with no output; `HTTPS://Prod.ence.do/x`
      -> 0 and the copy `https://Prod.ence.do/x`.
- [ ] Unit (test_registry `test_https_only_commands`): the commands that
      refuse `http://` are exactly the DECISIONS item 29 set (`attest
      token` only with a KID); `status`, `checkin`, `config`,
      `init-device`, `init-wizard`, `tls-recover`, `recovery`,
      `wipe-device`, `cert-install`, `reboot`, `selftest`, `defrag
      check`, `logs get`, `ext pair` take it.
- [ ] CLI (`tool_startup_cli`, the real binary): `--url prod.ence.do
      status`, `--url ftp://prod.ence.do keys list`, `--url https://
      status`, `--url http:/prod.ence.do status` and
      `EHEM_URL=prod.ence.do status` -> exit 2 with the message, no
      connection attempt; `EHEM_URL=HTTP://127.0.0.1:1 keys
      list` -> the http:// refusal (exit 2); `EHEM_URL=HTTPS://127.0.0.1:1
      status` and `--url http://127.0.0.1:1 status` pass the check
      (exit 1: the closed port).
