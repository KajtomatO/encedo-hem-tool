---
id: REQ-TOOL-038
title: Secret outputs - stdout or a new owner-only file, the tool's copies wiped, a warning on a terminal
status: draft
priority: must
revision: 2   # 2026-12-05 (second set of user decisions, (a)): the secret outputs of ecdh, cipher decrypt and cipher unwrap added; the not-secret list names cipher encrypt / wrap. Rev 1 = 2026-12-05: drafted for hem-tool 2.0.0 from the critique of the 2026-12-05 design drafts (section 2.1 "Secret outputs", section 5.4): one rule instead of four restatements in REQ-TOOL-042 / 045 / 046 / 047
source: user decision 2026-12-05 (hem-tool 2.0.0, scope "Everything bound" - HPKE open, X-Wing, KDF; "never a secret on the command line"); encedo-hem-c-api 2.0.0-rc1 include/ehem/crypto.h (ehem_hpke_opened_free "zeroizing the plaintext", ehem_mlkem_secret_free / ehem_mlkem_encaps_result_free zeroize the shared secret, ehem_kdf "the bytes leave the device and are secret"); design critique 2026-12-05 sections 2.1 and 5.4
depends_on: ["REQ-TOOL-020", "REQ-TOOL-029"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#3-the-cli"]
---

# Secret outputs - stdout or a new owner-only file, the tool's copies wiped, a warning on a terminal

hem-tool SHALL write a secret output - an output its command's REQ
declares secret: the plaintext of `hpke open`, the shared secret of
`xwing encaps` and `xwing decaps`, the derived bytes of `kdf`, the output
of `ecdh` (raw, hashed or HKDF), the plaintext of `cipher decrypt`, the
key material of `cipher unwrap` - only to
stdout or to a file the run creates as a new file with owner-only
permissions, refusing an existing path with the usage exit 2 before any
request, and wipe its own copies of the secret once it is written.

- **The file option** (`--out`, `xwing encaps --ss-out`): created
  exclusively by the run - an existing path, a symbolic link included, is
  exit 2 naming the path, checked before any request and again at the
  exclusive creation (which closes the race); POSIX mode 0600 whatever
  the umask; on Windows the file is created by the run and takes its
  directory's ACL (the help says so). A failed or short write removes the
  file and exits 1.
- **stdout on a terminal:** when the secret goes to stdout and stdout is
  a terminal, one stderr line comes first - `warning: <what> is secret
  key material and is printed on this terminal - use --out FILE` - and
  the output follows; to a pipe or a file there is no warning.
- **The tool's copies:** every buffer of the tool that held the secret
  (the device reply decoded, the encodings for stdout) is overwritten
  before it is released, on every return path, failures included; the
  device library zeroes its own copies.
- **Help:** each such command's page names the secret output, and its
  option row says "new file only" (REQ-TOOL-020).
- **Not secret** (keep their overwrite semantics): `hpke seal` outputs,
  `xwing encaps --ct-out`, `logs get --out`, `init-device --csr-out`,
  `cipher encrypt --out` (the envelope), `cipher wrap --out` (the blob);
  `mac gen`, `verify`, `attest` print nothing secret.
  Secret inputs (passphrase, master secret, OTP codes) are each command's
  REQ.

**Rationale:** the seven secret outputs of 2.0.0 are key material or
protected data (an HPKE or cipher plaintext, a KEM or ECDH shared secret,
KDF / HKDF output, unwrapped key material) that the HEM exists
to protect; once outside it, the tool is the last place that controls
where it lands. Overwriting an existing file would silently inherit that
file's permissions (possibly world-readable) or clobber a key the
operator meant to keep; exclusive creation with 0600 avoids both. A
warning rather than a refusal on a terminal keeps the commands usable
interactively while making the exposure visible (refusal is a listed
user decision). One REQ keeps the rule identical across the commands
and lets the tool implement it once.

**Acceptance criteria:**
- [ ] Unit (each of `hpke open --out`, `xwing encaps --ss-out`, `xwing
      decaps --out`, `kdf --out`, `ecdh --out`, `cipher decrypt --out`,
      `cipher unwrap --out`): an existing path -> exit 2, zero
      transport calls, the file's bytes and mode unchanged; a symbolic
      link to a missing target -> exit 2; a new path -> the file holds
      exactly the scripted secret and, on POSIX, has mode 0600 with the
      test's umask set to 000.
- [ ] Unit (Linux): `--out /dev/full`-style failure through a test seam
      (a write that fails after the creation) -> exit 1 and the file
      removed.
- [ ] Unit (terminal seam): with stdout reported as a terminal the secret
      on stdout is preceded by exactly one `warning:` line on stderr; with
      stdout a file, stderr has no `warning:` line.
- [ ] Unit: no stderr line of any outcome contains the secret's bytes in
      any encoding (base64, hex).
- [ ] Registry: the seven option rows contain "new file only"; the seven
      pages name the output as secret (test_registry).
- [ ] Review (C): every buffer that holds a secret is wiped through one
      shared wipe helper (no second copy of the helper in the sources).
