---
id: REQ-TOOL-067
title: hem-tool asks for the passphrase on the terminal, hidden, when EHEM_PASSPHRASE is not set
status: draft
priority: must
revision: 2   # 2026-12-13 (user decision on DECISIONS-TO-CONFIRM item 16, "hem_tool_login refuses "" instead of sending it": "allow """): an empty answer at the prompt is an answer - a login sends it and the device decides (its refusal is the usual login failure); only init-device, whose answer becomes the device's new passphrase, still refuses an empty one (exit 2, nothing sent). An empty EHEM_PASSPHRASE still counts as unset (the item's accepted default). Meaning change, the status stays draft. Rev 1 = 2026-12-05 (round-3 review: the cert-install exception of "Order" named): drafted for hem-tool 2.0.0 (second set of user decisions, (b): the prompt named as the replacement of the removed --passphrase)
source: rev 2 = user decision 2026-12-13 (workplan/T2-proposal/DECISIONS-TO-CONFIRM.md item 16, answered "allow """); user decision 2026-12-05, second set (b) ("REMOVE --passphrase ... refused with exit 2 and a message naming the replacement (EHEM_PASSPHRASE or the prompt ...)"); hem-tool 2.0.0 c/src/prompt.h (the no-echo prompt helper of REQ-TOOL-028: termios ECHO / SetConsoleMode, restored on every path and on Ctrl-C); BACKLOG.md item 9 (the passphrase in the shell history; a safer source)
depends_on: ["REQ-TOOL-018", "REQ-TOOL-019", "REQ-TOOL-020", "REQ-TOOL-028", "REQ-TOOL-031"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#3-the-cli"]
---

# hem-tool asks for the passphrase on the terminal, hidden

When a command needs the passphrase - a bearer command without
`--mobile`, a passphrase-only command, or `init-device`'s new user
password - and `EHEM_PASSPHRASE` is unset or empty, hem-tool SHALL read
the passphrase from the controlling terminal with echo off, after the
command's local checks and before its first request.

- **Where it reads:** the controlling terminal (`/dev/tty` on POSIX, the
  console `CONIN$` / `CONOUT$` on Windows) - never stdin or stdout - so a
  message or ciphertext piped on stdin (`sign`, `verify`, `hpke`,
  `cipher`) and the data on stdout stay untouched. The question
  `passphrase: ` goes to the terminal; the answer is not echoed and ends
  at the line end.
- **No terminal** (a pipe-only run: CI, cron, a service): exit 2 with
  nothing sent and the message `error: no passphrase - set
  EHEM_PASSPHRASE (no terminal to ask on), or use --mobile`.
- **Once per run:** the answer serves every login of the run (a
  re-acquisition after a device reboot included, REQ-TOOL-033); it is
  wiped from memory when the run ends. End of input is exit 2 with
  nothing sent. **An empty answer is an answer** (rev 2): the login sends
  it like any other passphrase and the device decides - a device that
  refuses it gives the usual login failure. (An `EHEM_PASSPHRASE` that is
  set but empty counts as unset: the prompt asks.)
- **`init-device`:** the passphrase becomes the device's user password, so
  it is asked twice and the two answers must match (a mismatch is exit 2,
  nothing sent); an empty answer is refused there (exit 2, nothing sent) -
  a device never gets an empty passphrase. `init-wizard` keeps its own dialogue (REQ-TOOL-028).
- **Never asked:** with `--mobile`, by the no-credential commands
  (`status`, `checkin`, `keys types`, `--help`, `--version`), or when
  `EHEM_PASSPHRASE` holds a value - which keeps every scripted use as it
  is.
- **Order:** after the local argument checks (a usage error never costs
  the user a typed passphrase) and before the firmware check of
  REQ-TOOL-031, so a run that ends with exit 2 has sent nothing.
  **One exception, `cert-install`:** it asks only when an install is
  needed (REQ-TOOL-003 step 3), after the check-in and the skip-if-current
  comparison, so a credential-less run can still end "already current"
  with exit 0. Its exit 2 for a missing passphrase therefore comes after
  that traffic (on firmware 1.3.1 the check-in may already have stored the
  delivered certificate - a rerun with a passphrase reboots into it); its
  help page and `conformance/exit-codes.json` give that exit 2 its own
  row.

**Rationale:** user decision 2026-12-05 (second set) removes
`--passphrase` and names the environment variable "or the prompt" as its
replacement; hem-tool 1.x had no prompt outside `init-wizard`, so without
one an interactive user would have to export the secret into the shell
environment. Reading the terminal rather than stdin keeps the binary data
paths of the crypto commands intact, as `ssh`, `gpg` and `sudo` do. Asking
before any traffic keeps exit 2's promise ("refused before anything was
sent"). A stored session (BACKLOG item 9) stays a later option.

**Acceptance criteria:**
- [ ] Unit (the prompt helper's terminal hook, fake transport):
      `EHEM_PASSPHRASE` unset, a scripted terminal answering `pw` ->
      `keys list` logs in with `pw`; the question appears on the terminal
      stream, nothing on stdout; stdin data given to `sign` reaches the
      sign request unchanged.
- [ ] Unit: no terminal -> exit 2 with the message and zero transport
      calls; end of input -> exit 2, zero calls; a usage error (e.g.
      `sign` without KID) -> exit 2 with no question asked.
- [ ] Unit (rev 2): an empty answer is kept for the run and sent - the
      login's token request equals the one of an empty passphrase given
      directly and differs from another passphrase's; a core command given
      an empty passphrase sends it (no usage exit).
- [ ] Unit: `--mobile`, `status`, and `EHEM_PASSPHRASE=x` -> no question.
- [ ] Unit: `init-device` asks twice; two different answers -> exit 2, zero
      calls; an empty answer -> exit 2, nothing kept (rev 2); equal answers
      -> the init body carries the user key of that passphrase.
- [ ] Unit (pseudo-terminal, Linux): echo is off during the answer and
      restored after a normal and an early return (the REQ-TOOL-028
      helper's test, extended).
- [ ] Attended: one bearer command on Linux and on Windows answering the
      prompt; the passphrase is not shown.
