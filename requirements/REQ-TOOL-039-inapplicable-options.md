---
id: REQ-TOOL-039
title: An option the command does not take is a usage error, not silently ignored
status: draft
priority: should
revision: 2   # 2026-12-05 (second set of user decisions, (b)): --passphrase is no longer a shared option; --passphrase, --master-words, --master-secret-hex are removed options with pointers (REQ-TOOL-020 rev 6, REQ-TOOL-021 rev 6). Rev 1 = 2026-12-05: drafted for hem-tool 2.0.0 from the critique of the 2026-12-05 design drafts (section 8; notes-crypto open question 8)
source: user decision 2026-12-05 (hem-tool 2.0.0, scope "Everything bound": about 25 new command options); design critique 2026-12-05 section 8 and notes-crypto.md open question 8 (main.c parses every option globally, before it knows the command; an option a command does not use is ignored silently today); REQ-TOOL-020 (the command registry lists each command's options)
depends_on: ["REQ-TOOL-020"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#3-the-cli"]
---

# An option the command does not take is a usage error, not silently ignored

hem-tool SHALL refuse with the usage exit 2, before any request and
before any prompt, a command-line option that is neither in the
command's own option list of the command registry nor one of the shared
connection/auth options.

- **The message:** `error: <option> is not an option of '<command>' - see
  hem-tool help <command>`, one line on stderr.
- **Always accepted:** the shared options (`--url`, `--cacert`,
  `--insecure`, `--mobile`, `--timeout`), `--help` and
  `--version`. An option the tool does not know at all stays the existing
  "unknown option" usage error.
- **Removed options** get a pointer instead of the plain message:
  `random --kid` (REQ-TOOL-010) - "removed in hem-tool 2.0: the device
  random needs no key"; on every command, in both the `--opt VALUE` and
  the `--opt=VALUE` spelling and without echoing the value, `--passphrase`
  (REQ-TOOL-020) - "removed in hem-tool 2.0.0 - set EHEM_PASSPHRASE or let
  hem-tool ask (hidden prompt, REQ-TOOL-067), or use --mobile",
  `--master-words` and `--master-secret-hex` (REQ-TOOL-021) - "removed in
  hem-tool 2.0.0 - set EHEM_MASTER_WORDS / EHEM_MASTER_SECRET_HEX or use
  --master-file FILE". These three are refused while the arguments are
  parsed, before `--help` / `--version` are acted on.
- **One source:** the check reads the registry's option lists, the same
  data the per-command help renders (REQ-TOOL-020), so an option that is
  documented is accepted and an accepted option is documented.
- Environment variables are not options and are not checked.

**Rationale:** hem-tool 2.0.0 adds about 25 options across a dozen new
subcommands, several with similar names (`--kdf` / `--alg`, `--time` /
`--timeout`, `--out` / `--ct-out` / `--ss-out`). Silently ignoring an
option a command does not take turns a mistake into a different run with
exit 0 - `kdf KID --aead X` derives as if nothing were given, `xwing
decaps --ss-out f` prints the secret on stdout. The registry already
knows each command's options, so the check costs one table walk. The
behaviour change (a script that passed an unused option now fails) is
allowed in a major release.

**Acceptance criteria:**
- [ ] Unit (registry-driven checker): for every registered command each
      of its documented options and each shared option is accepted;
      `kdf KID --aead X`, `keys list --wait`, `status --label x` and
      `xwing decaps KID --x25519-kid K2 --ss-out f` -> exit 2 naming the
      option and the command, zero transport calls.
- [ ] Unit: `random 16 --kid K` -> exit 2 with the "removed in hem-tool
      2.0" line; `keys list --passphrase pw`, `--passphrase=pw status`,
      `init-device --master-words "a b"`, `init-device
      --master-secret-hex 00`, `--passphrase pw --help` -> exit 2 with the
      removal line naming the replacement, the value nowhere in the
      output, zero transport calls.
- [ ] Unit: every option row of the registry is accepted by the checker
      for its command (no documented option is refused).
- [ ] CLI (`tool_startup_cli` on the real binary): `keys types --wait`
      -> exit 2 with the message; `keys types --url x` -> exit 0.
