<!-- Replacement text for BACKLOG.md "### 9. A safer way to pass the passphrase"
     (user decision 2026-12-05, second set (b)). Drop-in: replaces the whole
     section body; the heading is unchanged. -->

### 9. A safer way to pass the passphrase

User note 2026-10-19 (not analysed): the passphrase lands in the console
history; consider sessions — a `hem-tool login` that takes the passphrase
safely from the user — though how to store it is open.
Status (user decision 2026-12-05, hem-tool 2.0.0): the command-line
sources are gone — `--passphrase` (deprecated since 1.2.0) and the
init-device flags `--master-words` / `--master-secret-hex` were removed;
each is refused with exit 2 naming its replacement (REQ-TOOL-020 rev 6,
REQ-TOOL-021 rev 6 - proposed, awaiting approval; REQ-TOOL-039 rev 2,
draft). The passphrase now comes from
`EHEM_PASSPHRASE` or a hidden prompt on the terminal (REQ-TOOL-067), or
`--mobile` replaces it. What stays open here is the session idea — one
login reused across runs without the secret in the environment (where
`EHEM_PASSPHRASE` still leaves it visible to the user's other processes):
a token cache file or an agent, its storage and lifetime.
