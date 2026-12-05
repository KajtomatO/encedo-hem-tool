---
id: REQ-TOOL-043
title: The HPKE sealed-message envelope - one ASCII text form written by hpke seal and read by hpke open
status: draft
priority: should
revision: 1   # 2026-12-05: drafted for hem-tool 2.0.0 (crypto commands group)
source: user decision 2026-12-05 (hem-tool 2.0.0, scope "Everything bound": HPKE seal / open commands); encedo-hem-c-api 2.0.0-rc1 include/ehem/crypto.h, HPKE section ("the receiver needs enc, ct, the suite (names or IANA ids, both in the result), info and aad"; ehem_hpke_suite names + IANA ids; EHEM_HPKE_ENC_MAX 1568, EHEM_HPKE_CT_MAX 2064); the labeled-line output precedent of `logs key` (REQ-TOOL-012)
depends_on: ["REQ-TOOL-029", "REQ-TOOL-030"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#3-the-cli", "ARCHITECTURE.md#2-specification-and-conformance"]
---

# The HPKE sealed-message envelope

The sealed message that `hpke seal` writes (REQ-TOOL-041) and `hpke open`
reads (REQ-TOOL-042) SHALL be this 7-bit ASCII text, one `name: value`
field per line:

```
format: hem-tool-hpke-v1
mode: base
suite: 0020-0001-0003
kem: DHKEM-X25519
kdf: HKDF-SHA256
aead: CHACHA20-POLY1305
enc: <standard padded base64 of the encapsulated key, one line>
ct: <standard padded base64 of the AEAD ciphertext || 16-byte tag, one line>
```

- **Writing:** exactly these eight lines in this order, each ended by one
  LF, a single space after each colon; `suite` is the three IANA HPKE ids
  (KEM, KDF, AEAD) as four lowercase hex digits each, joined by `-`; `kem`,
  `kdf`, `aead` are the suite names the device reported.
- **Reading:** the first line is `format: hem-tool-hpke-v1`; then each
  field at most once, in any order; `kdf`, `aead`, `enc` and `ct` are
  required; `mode`, when present, is `base`; `suite` and `kem` are
  informative (for foreign receivers) and not interpreted; LF or CRLF line
  ends, an optional final line end and trailing blank lines are accepted.
  Anything else is refused as a usage error (exit 2) before any request:
  another first line, an unknown or repeated field, a value that is not
  strict base64, an `enc` of 0 or over 1568 bytes, a `ct` outside
  17..2064 bytes, or an input over 8192 bytes.
- The envelope carries no `info` and no `aad`: the opener supplies them.

**Rationale:** one self-describing value is what an operator stores or
sends; foreign RFC 9180 receivers need the suite (names and IANA ids),
`enc` and `ct`, all of which are here. A line format rather than JSON
needs no JSON parser in the tool (the SDK exports none, and every
implementation can read this format in a few lines), stays readable and
greppable, and is ASCII by construction (REQ-TOOL-029). The version line
lets a later format coexist. Info and aad are left out on purpose: HPKE
binds them so that the receiver can check its own expectation, which a
copy supplied by the sender would defeat. Pinning the bytes under
`conformance/` (REQ-TOOL-030) keeps envelopes interchangeable between
implementations of hem-tool.

**Acceptance criteria:**
- [ ] `conformance/hpke-envelope.json` holds write vectors (suite ids,
      names, enc and ct as hex -> the exact envelope text) for at least
      DHKEM-X25519 / HKDF-SHA256 / CHACHA20-POLY1305 (enc 32 B) and
      X-Wing / HKDF-SHA256 / AES256-GCM (enc 1120 B), and read vectors
      (text -> kdf, aead, enc, ct, or "refused"): fields reordered, CRLF
      line ends, no final line end, trailing blank lines -> accepted;
      another `format` line, an unknown field `info:`, a repeated `ct`,
      `mode: auth`, unpadded base64, a missing `aead`, an enc of 1569
      bytes, a ct of 16 bytes -> refused.
- [ ] Each implementation's unit test runs both vector sets against its
      writer and reader; a refused envelope given to `hpke open` exits 2
      with zero transport calls.
- [ ] Round trip (unit): any envelope the writer produces reads back to
      the same kdf, aead, enc and ct.
