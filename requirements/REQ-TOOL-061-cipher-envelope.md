---
id: REQ-TOOL-061
title: The cipher envelope - one ASCII text form written by cipher encrypt and read by cipher decrypt
status: draft
priority: should
revision: 1   # 2026-12-05: drafted for hem-tool 2.0.0 (second set of user decisions, (a))
source: user decision 2026-12-05, second set (a) ("cipher ... encrypt / decrypt"); encedo-hem-c-api 2.0.0-rc1 include/ehem/crypto.h ehem_ciphertext (the IV the device generates: 16 B CBC, 12 B GCM / ChaCha; the 16-byte tag of AEAD, separate from the ciphertext; ciphertext_len the padded length for CBC) and EHEM_CIPHER_CT_MAX 2064; the format precedent REQ-TOOL-043 (the HPKE envelope)
depends_on: ["REQ-TOOL-029", "REQ-TOOL-030", "REQ-TOOL-043"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#3-the-cli", "ARCHITECTURE.md#2-specification-and-conformance"]
---

# The cipher envelope

The encrypted message that `cipher encrypt` writes (REQ-TOOL-059) and
`cipher decrypt` reads (REQ-TOOL-060) SHALL be this 7-bit ASCII text, one
`name: value` field per line:

```
format: hem-tool-cipher-v1
alg: AES256-GCM
iv: <standard padded base64 of the IV / nonce, one line>
tag: <standard padded base64 of the 16-byte tag, one line - AEAD only>
ct: <standard padded base64 of the ciphertext without the tag, one line>
```

- **Writing:** these lines in this order, each ended by one LF, a single
  space after each colon; `alg` is the selector the device used; `tag` is
  written for GCM / ChaCha20-Poly1305 and never for CBC (so a CBC
  envelope has four lines).
- **Reading:** the first line is `format: hem-tool-cipher-v1`; then each
  field at most once, in any order; `alg`, `iv` and `ct` are required;
  `tag` is required for an AEAD `alg` and refused for CBC; LF or CRLF line
  ends, an optional final line end and trailing blank lines are accepted.
  Refused as a usage error (exit 2) before any request: another first
  line, an unknown or repeated field, an `alg` other than the seven
  literals, a value that is not strict base64, an `iv` of a length the
  `alg` does not take (CBC 16; GCM 12 or 16; ChaCha20-Poly1305 12), a
  `tag` other than 16 bytes, a `ct` outside 1..2064 bytes or, for CBC, not
  whole 16-byte blocks, an input over 8192 bytes.
- The envelope names no key, peer, context, salt or aad: the decrypting
  side supplies them (the same choice as REQ-TOOL-043).

**Rationale:** the IV and tag must travel with the ciphertext; one
self-describing value is what an operator stores. The line format and its
rules copy the HPKE envelope (REQ-TOOL-043) so one reader design serves
both and foreign tools decode it with `sed` and `base64`. Leaving the key
context out keeps a copied envelope from naming the key that opens it,
and the aad out lets the receiver enforce its own expectation. Pinning
vectors under `conformance/` (REQ-TOOL-030) keeps implementations
interchangeable.

**Acceptance criteria:**
- [ ] `conformance/cipher-envelope.json` holds write vectors (alg, iv,
      tag, ct as hex -> the exact text) for AES256-GCM (iv 12, tag 16),
      CHACHA20-POLY1305 and AES128-CBC (iv 16, no tag line), and read
      vectors: fields reordered, CRLF, no final line end, trailing blank
      lines, a GCM iv of 16 bytes -> accepted; another `format` line, an
      unknown field `aad:`, a repeated `iv`, `alg: aes256-gcm`, a CBC
      envelope with a `tag`, a GCM envelope without one, a ChaCha iv of
      16 bytes, a CBC ct of 17 bytes, unpadded base64, a ct of 2065 bytes
      -> refused.
- [ ] Each implementation's unit test runs both vector sets against its
      writer and reader; a refused envelope given to `cipher decrypt`
      exits 2 with zero transport calls.
- [ ] Round trip (unit): any envelope the writer produces reads back to the
      same alg, iv, tag and ct.
