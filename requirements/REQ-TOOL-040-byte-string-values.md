---
id: REQ-TOOL-040
title: Byte-string option values - hex:, b64:, file: or text:, an unprefixed value refused
status: draft
priority: should
revision: 2   # 2026-12-05 (second set of user decisions): rationale wording only - `--passphrase` was removed in 2.0.0 (REQ-TOOL-020 rev 6); the rule's scope sentence already covers the BYTES options of the second-set commands (verify --sig, mac verify --mac, ecdh / cipher --salt --info --hkdf-ctx --aad --iv --tag, attest --nonce). No meaning change. Rev 1 = 2026-12-05: drafted for hem-tool 2.0.0 (crypto commands group: hpke, xwing, kdf); critique pass the same day: an unprefixed value is refused (a missing prefix would silently derive another key), the options with their own forms listed
source: user decision 2026-12-05 (hem-tool 2.0.0 on encedo-hem-c-api 2.0.0-rc1, scope "Everything bound" - new HPKE, X-Wing and KDF commands; "never a secret on the command line"); encedo-hem-c-api 2.0.0-rc1 include/ehem/crypto.h, HPKE section (info 1..128 and aad 1..256 bytes, binary) and ehem_kdf (salt and info 1..128 bytes, binary; SP 800-108 fixed input data "Label || 0x00 || Context" built by the caller)
depends_on: ["REQ-TOOL-029", "REQ-TOOL-030"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#3-the-cli"]
---

# Byte-string option values - hex:, b64:, file: or text:, an unprefixed value refused

Every hem-tool option that its per-command help documents as taking
`BYTES` (`--info`, `--aad` and `--salt` of `hpke`, `kdf` and `otp
derive`) SHALL decode its value by this one rule, before any network
traffic:

- `hex:H` - the bytes of the hexadecimal string `H` (even length, upper or
  lower case, no separators);
- `b64:B` - the standard, padded base64 `B` decoded (RFC 4648 section 4);
- `file:PATH` - the whole contents of the file `PATH`, binary-safe;
- `text:T` - the bytes of `T` exactly as given (also the way to pass a
  literal that itself starts with `hex:`, `b64:`, `file:` or `text:`);
- any other non-empty value - refused: `use text:<value> for a literal`.

An empty value, or one that decodes to zero bytes, means the option is
absent. A value without one of the four prefixes, a malformed `hex:` /
`b64:` value, an unreadable `file:`, or a decoded length above the
option's cap (stated in the command's REQ and help) is a usage error:
exit 2, naming the option, with no request sent. The rule never applies
to the message, plaintext or ciphertext of a command: those are read from
`--in FILE` / stdin (or the files a command names), never from the
command line. Options with their own documented forms are outside this
rule: `--sigctx` (literal, REQ-TOOL-008) and `--challenge` (hex,
REQ-TOOL-012).

**Rationale:** the HPKE info / aad and the KDF salt / info are binary in
general (an SP 800-108 fixed input carries a 0x00 separator; RFC 5869 and
RFC 9180 test vectors are hex), yet in practice usually a short ASCII
label. One prefix rule serves both without doubling every option
(`--info` / `--info-hex` / `--info-file`) and keeps the help pages short
(REQ-TOOL-020). `file:` lets a long or sensitive context stay off the
command line (shell history, process list - the reason `--passphrase` was
deprecated). The prefixes follow the `pass:` / `file:` / `env:` convention
operators know from OpenSSL. An unprefixed literal is refused because a
forgotten or mistyped prefix (`--salt hex00ff`, `--info file.bin`) would
otherwise derive from the literal bytes and give a different key with
exit 0; the explicit `text:` costs five characters. Pinning the decoding table under
`conformance/` (REQ-TOOL-030) keeps every implementation byte-identical.

**Acceptance criteria:**
- [ ] `conformance/byte-values.json` pins the decoding table, and the unit
      test of each implementation runs it: `text:abc` -> `616263`;
      `text:hex:00` -> `6865783a3030`; `hex:00FF` -> `00ff`; `b64:AAE=` ->
      `0001`; `file:<a 3-byte file holding 00 0a ff>` -> `000aff`; ``
      (empty), `hex:`, `b64:`, `text:` -> absent; `abc`, `hex00ff`,
      `file.bin`, `HEX:00` (prefixes are lower case), `hex:0`, `hex:zz`,
      `hex:00 11`, `b64:AAE` (unpadded), `b64:A A=`, `file:<missing path>`
      -> refused.
- [ ] A refused value exits 2 with one line naming the option and zero
      transport calls (unit, on `hpke seal --info hex:0`, `kdf KID --salt
      b64:AAE` and `kdf KID --info app`, whose message contains
      `text:app`).
- [ ] A decoded length one above the cap exits 2 with zero transport
      calls, and exactly the cap is sent: `hpke seal --info` 129 / 128
      bytes, `hpke seal --aad` 257 / 256, `kdf --salt` and `--info` 129 /
      128 (unit; `file:` values of those sizes, so a `file:` is read no
      further than cap + 1 bytes).
- [ ] The per-command help of `hpke seal`, `hpke open`, `kdf` and `otp
      derive` states the rule (the four prefixes, no unprefixed value)
      once each (unit on the registry text, REQ-TOOL-020).
