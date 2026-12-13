# Conformance vectors

Language-neutral test data every hem-tool implementation checks itself
against (REQ-TOOL-030). The requirements in `requirements/` say what the CLI
does; the files here pin the bytes where a requirement has an exact answer.

| File | What it pins | Source |
|---|---|---|
| `qr-payload.json` | the pairing QR payload (`ext pair`): key order, compact JSON, `hash` = base64(SHA-256(request)), escaping, empty fields | REQ-TOOL-016; the Encedo Manager's `pairdeviceNow` and the SDK's `ehem_ext_qr_payload` (encedo-hem-c-api 1.2.0, STEP-M12-137) |
| `exit-codes.json` | the exit codes of every command, and the codes every command shares (0, 1, 2, 12, 13/14, 15 firmware below 1.3.0, 16 device state) | REQ-TOOL-003 ... 066 (47 commands; common 2 also REQ-TOOL-067 / 068); the C implementation's command registry and per-command help pages at hem-tool 2.0.0 |
| `byte-values.json` | how a `BYTES` option value decodes: the `hex:` / `b64:` / `file:` / `text:` prefixes, the empty (absent) and the refused values | REQ-TOOL-040; the C implementation's `bytes_arg.c` at hem-tool 2.0.0 |
| `hpke-envelope.json` | the `hpke seal` / `hpke open` envelope (`hem-tool-hpke-v1`): the exact text the writer gives for a suite, enc and ct; the texts a reader accepts (with their kdf / aead / enc / ct) and the ones it refuses | REQ-TOOL-043; the C implementation's `hpke_cmd.c` at hem-tool 2.0.0 (read at run time by `test_hpke_envelope`) |
| `cipher-envelope.json` | the `cipher encrypt` / `cipher decrypt` envelope (`hem-tool-cipher-v1`): the exact text the writer gives for an alg, iv, tag and ct; the texts a reader accepts (with their alg / iv / tag / ct) and the ones it refuses | REQ-TOOL-061; the C implementation's `cipher_cmd.c` at hem-tool 2.0.0 (read at run time by `test_cipher_envelope`) |

The 2.0.0 rows (the codes 15 / 16, `byte-values.json`, the two envelopes)
belong to requirements that are drafts until the user approves milestone
T2 (ARCHITECTURE.md §7): the new REQ-TOOL-031 ... 067 and the revisions of
the approved REQ-TOOL-003 ... 028 whose codes changed.

Rules:

- A vector changes only through the requirement it belongs to (§6.2 of
  REQUIREMENTS-MANAGEMENT.md): the requirement's revision names the
  change, the vector follows.
- Each implementation's test suite reads these files, or carries copies that
  a gate compares against them (the C implementation: `conformance_sync`).
- New vectors come with the requirement that needs them; the C eJWT and
  certificate fixtures stay C headers until a second implementation needs
  them.
