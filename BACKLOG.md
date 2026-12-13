# Backlog

Unscheduled work. Nothing in this file has a milestone, a requirement or a
step, and no implementation promises any of it. An item leaves this file
only by user decision into a milestone of [ARCHITECTURE.md](ARCHITECTURE.md)
§7, after which it is decomposed per
[REQUIREMENTS-MANAGEMENT.md](REQUIREMENTS-MANAGEMENT.md) §5.3.

Items 6–9, 11 and 12 moved here from encedo-hem-c-api's BACKLOG.md on
2026-10-27 (user decision: hem-tool is its own deliverable); their numbers
and dated notes are kept as they were. They concern the CLI's behaviour, so
they apply to every implementation unless marked.

## Items

### 6. `init-wizard` explains the fields it asks for

User note 2026-10-19 (from the 1.2.0-rc1 test; not analysed): the wizard
should explain some of the fields — what `origin` or `dnsd` is, why it is
needed and how it affects the HEM.

### 7. `init-wizard` readability

User note 2026-10-19 (not analysed): the wizard should be more readable —
colours, maybe a simple GUI.

### 8. Backup words: scrollback and a file

User note 2026-10-19 (not analysed): the backup words stay visible in the
terminal history (scrolling up); there should be an option to save them to
a file.

### 9. A safer way to pass the passphrase

User note 2026-10-19 (not analysed): the passphrase lands in the console
history; consider sessions — a `hem-tool login` that takes the passphrase
safely from the user — though how to store it is open.
Status (user decision 2026-12-05, hem-tool 2.0.0): the command-line
sources are gone — `--passphrase` (deprecated since 1.2.0) and the
init-device flags `--master-words` / `--master-secret-hex` were removed;
each is refused with exit 2 naming its replacement (REQ-TOOL-020 rev 6,
REQ-TOOL-021 rev 6 - drafts since the T2 impact analysis was approved,
2026-12-13; REQ-TOOL-039 rev 2, draft). The passphrase now comes from
`EHEM_PASSPHRASE` or a hidden prompt on the terminal (REQ-TOOL-067), or
`--mobile` replaces it. What stays open here is the session idea — one
login reused across runs without the secret in the environment (where
`EHEM_PASSPHRASE` still leaves it visible to the user's other processes):
a token cache file or an agent, its storage and lifetime.

### 11. `hem-tool random` is slow

User note 2026-10-19 (not analysed): `hem-tool random` takes a long time —
investigate; update the help text or the algorithm. Does it create a key
only for itself? Perhaps keep that key instead of removing it every time:
by default create it only if absent, with options to clean up and to use
another existing key. (Background: the firmware's RNG endpoint is disabled,
so the SDK harvests IVs through crypto calls, which need a key.)
Status 2026-12-05: addressed by hem-tool 2.0.0 (milestone T2, user
decision 2026-12-05 "everything bound" - the 2.0 features of the existing
commands). On firmware 1.3.x `random` makes one request to the device's
random generator (a DRBG seeded from its TRNG; SDK 2.0 `ehem_random`) -
no key is created or removed, `--kid` is removed, and N goes up to 8192
(REQ-TOOL-010 rev 3, a draft since the T2 impact analysis was approved,
2026-12-13). The 1.x behaviour stays in hem-tool 1.3.0 for
firmware 1.2.2, where the device's random endpoint is disabled. Per this
file's rule the item leaves the backlog when the user approves T2 with
this in it; until then it stays here, marked.

### 12. `[c]` hem-tool on Windows: device strings in the console's OEM code page

Found 2026-10-20 while fixing the `ext pair` QR display (not analysed):
hem-tool writes UTF-8 to stdout, and a Windows console decodes it in its
OEM code page — a non-ASCII key label, user name or hostname from the
device (the device and the Manager are UTF-8) shows as mojibake there, and
what the wizard reads from the console comes back in that code page. The
QR fix bypasses the code page for the QR rows only. Options: switch the
console to UTF-8 for the process (`SetConsoleOutputCP(65001)` +
`SetConsoleCP(65001)`, restored at exit — also on Ctrl-C, as the prompt
helper restores the echo), or a wide-char console path for all console
I/O.

### 13. `--ip` for the recovery commands

User note 2026-12-13 (not analysed): "Add a note for future: consider
'--ip' for recovery related commands."
Context: `recovery`, `tls-recover`, `cert-install` and `init-device` run
against an `http://` URL on an address such as 192.168.7.1 while the
device has no valid TLS name. Today a URL with an IP works for the
commands that take `http://` (`status` shows `hostname:`), but `https://`
by IP fails the certificate's name check. An `--ip` option could pass the
address while keeping the name in the URL (libcurl's `CURLOPT_RESOLVE` /
`CURLOPT_CONNECT_TO`); the SDK transport offers neither today, so it
needs an SDK change first.

## Candidates (no decision taken)

- **Other implementations** (JavaScript on hem-sdk-js, Python on
  encedo-hem-python-api) — the reason this repository is laid out as it is;
  none planned. A second implementation also triggers converting the C
  eJWT/certificate test fixtures into `conformance/` vectors.
- **`hem-tool fw-upgrade`** — the CLI over the SDK's `system/upgrade`
  family, which is itself unbound (encedo-hem-c-api BACKLOG items 1–2);
  still open at SDK 2.0.0 (re-checked 2026-12-13). With firmware 1.3.x an
  upgrade from 1.2.2 wipes the device (KNOWN-ISSUES.md).
- **`diag/*`** — a hem-tool-only implementation is one of the two candidate
  shapes (encedo-hem-c-api BACKLOG item 4); the SDK stays diag-free either
  way. Still open at SDK 2.0.0 (re-checked 2026-12-13).
- **SDK 2.0 bindings outside the 2026-12-05 scope list** - `storage
  unlock|lock` (the USB disks, `ehem_storage_unlock` / `_lock`) and
  `shutdown` (`ehem_system_shutdown`) have no hem-tool command in 2.0.0
  (found 2026-12-05 by comparing the SDK's public functions with the C
  sources; not analysed).
- **Follow-ups the 2.0 design left open** (2026-12-05, not analysed): a
  repeatable `ecdh --hkdf` output (the device derives up to 8 keys from
  one agreement), a general `keys derive` beside `otp derive`, a `kem`
  command for plain ML-KEM beside `xwing`, `mac gen --out`.

## Provenance

Items 6–12 were user notes of 2026-10-19/20 in encedo-hem-c-api; item 10
of that file ("Split hem-tool from the SDK") became this repository.
Numbers 1–5 and 10 are not reused here. Item 13 is the first note made
here (2026-12-13).
