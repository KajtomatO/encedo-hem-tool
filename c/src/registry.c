/*
 * registry.c — the hem-tool command registry + help rendering + URL
 * resolution (see registry.h).
 *
 * implements: REQ-TOOL-017, REQ-TOOL-068 rev 2 (the URL scheme check and
 *             the one table of the commands that refuse http://), REQ-TOOL-019, REQ-TOOL-020 (rev 5: the folded
 *             top page, per-command exit codes), REQ-TOOL-027 (the keys gen
 *             type list and the keys types entry), REQ-TOOL-028 (the
 *             init-wizard entry), REQ-TOOL-039 (the accepted options),
 *             REQ-TOOL-034 / 035 / 036 (--policy, --factory, --pubkey),
 *             REQ-TOOL-041 .. 047 (the hpke / xwing / kdf entries: options,
 *             the BYTES rule, the secret outputs named, hpke open's exit 3),
 *             REQ-TOOL-048 .. 052, 054 (the otp / defrag / config entries:
 *             options, the device-clock default, the derive recipe, the
 *             REBOOTS warning and the --yes limit, the exit rows),
 *             REQ-TOOL-055 .. 058 (the verify / ecdh / mac entries: options,
 *             the raw-secret rule, the bare-secret HMAC key, the exit-3
 *             rows), REQ-TOOL-020 rev 7 (the top page without a line cap:
 *             every shared option and every top-level command on its own
 *             line, the common exit codes one row each, every line within
 *             80 columns),
 *             REQ-TOOL-059 .. 066 (the cipher / attest / keys import entries:
 *             options, the derivation formulas, the envelope, CBC not
 *             authenticated, UNVERIFIED, the exit-3 rows)
 */
#include "registry.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "attest_cmd.h" /* the verifier checklists (REQ-TOOL-064 / 065) */
#include "bytes_arg.h"  /* the BYTES rule paragraph (REQ-TOOL-040) */
#include "cipher_cmd.h" /* the derivation formulas (REQ-TOOL-059 / 062) */
#include "keys.h"       /* HEM_KEYS_GEN_NIST_MODE (REQ-TOOL-009) */
#include "keytypes.h"   /* the keys gen type list (REQ-TOOL-027) */
#include "otp_cmd.h"    /* the otp derive recipe (REQ-TOOL-050) */

/* --- per-command option tables -------------------------------------------- */

static const hem_cmd_option OPT_CERT_INSTALL[] = {
    { "--force",          "install even when the device already serves the "
                          "delivered certificate" },
};
static const hem_cmd_option OPT_KEYS_LIST[] = {
    { "--pubkey",         "print each key's public key (base64) - needs the "
                          "device policy pubkey_in_list" },
};
static const hem_cmd_option OPT_KEYS_PUB[] = {
    { "--hex",            "print the material as lowercase hex" },
    { "--raw",            "ONLY raw bytes on stdout (pipe-friendly)" },
};
static const hem_cmd_option OPT_KEYS_GEN[] = {
    { "--label LABEL",    "the key label (required, 1..64 printable ASCII)" },
    { "--descr STR",      "description (raw bytes, max 128; not starting "
                          "EXTAID)" },
    { "--mode MODE",      "one of ECDH | ExDSA | ECDH,ExDSA | ECDH_RAW | "
                          "ECDH_RAW,ExDSA | HPKE (NIST-P/K default "
                          HEM_KEYS_GEN_NIST_MODE ")" },
};
static const hem_cmd_option OPT_KEYS_RM[] = {
    { "--all",            "target every non-protected key" },
    { "--label-prefix P", "target keys whose label starts with P (repeatable; "
                          "protected keys need the exact label)" },
    { "--dry-run",        "show what would be deleted, delete nothing" },
    { "--yes",            "skip the bulk prompt (never for protected keys)" },
};
static const hem_cmd_option OPT_KEYS_UPDATE[] = {
    { "--label LABEL",    "the new label (1..64 printable ASCII); omitted "
                          "keeps it" },
    { "--descr STR",      "the new descr (max 128 bytes); \"\" removes it, "
                          "omitted keeps it" },
    { "--yes",            "skip prompts (ignored for protected keys)" },
};
static const hem_cmd_option OPT_LOGS_GET[] = {
    { "--out FILE",       "write the log file here (default: stdout)" },
};
static const hem_cmd_option OPT_SIGN[] = {
    { "--alg ALG",        "selector (e.g. Ed25519, SHA256WithECDSA, ML-DSA, "
                          "HashML-DSA-SHA256, ML-DSA-mu); omitted -> from "
                          "the key type" },
    { "--in FILE",        "read the message from FILE (default: stdin; "
                          "max 2048 bytes)" },
    { "--sigctx STR",     "context, 1..255 bytes: Ed25519ctx / Ed*ph and "
                          "ML-DSA (not ML-DSA-mu)" },
    { "--deterministic",  "ECDSA / EdDSA: an RFC 6979 deterministic nonce "
                          "(not ML-DSA)" },
    { "--p1363",          "ECDSA: print raw r || s (IEEE P1363) instead of "
                          "DER" },
    { "--hex",            "print the signature as lowercase hex" },
    { "--raw",            "ONLY raw signature bytes on stdout" },
};
/* implements: REQ-TOOL-055 / 056 / 057 / 058 - verify, ecdh and mac. The
 * peer options have otp derive's shapes (one shape per flag name). */
static const hem_cmd_option OPT_VERIFY[] = {
    { "--sig BYTES",      "the signature (required): b64:<sign's output>, "
                          "hex:<sign --hex>, file:<sign --raw file>" },
    { "--alg ALG",        "the signing selector (sign's vocabulary); omitted "
                          "-> from the key type" },
    { "--in FILE",        "read the message from FILE (default: stdin; "
                          "1..2048 bytes, the bytes sign read)" },
    { "--sigctx STR",     "the signing context, 1..255 bytes (as given to "
                          "sign)" },
    { "--p1363",          "ECDSA: the signature is raw r || s (IEEE P1363), "
                          "not DER" },
};
#define PEER_ROWS \
    { "--peer-kid KID2",  "a stored peer key of KID's curve with ECDH" },   \
    { "--peer-pub FILE",  "the peer's raw public key, 1..67 bytes (the form " \
                          "of keys pub --raw)" }
static const hem_cmd_option OPT_ECDH[] = {
    PEER_ROWS,
    { "--hash H",         "output a digest of the secret: SHA2-256 | -384 | "
                          "-512, SHA3-256 | -384 | -512" },
    { "--hkdf ALG",       "output HKDF over the secret: HKDF-SHA2-256 | "
                          "HKDF-SHA2-384 | HKDF-SHA2-512" },
    { "--salt BYTES",     "with --hkdf: the HKDF salt, 0..128 bytes" },
    { "--info BYTES",     "with --hkdf: the HKDF info as is, 0..128 bytes "
                          "(not starting \"encedo-\")" },
    { "--len N",          "with --hkdf: output bytes, 16..128 (default 32 / "
                          "48 / 64 by the hash)" },
    { "--out FILE",       "write the raw bytes here: new file only, "
                          "owner-only (recommended)" },
    { "--hex",            "print lowercase hex (default: base64)" },
    { "--raw",            "ONLY the raw bytes on stdout" },
};
static const hem_cmd_option OPT_MAC_GEN[] = {
    { "--hash H",         "with a peer (required): SHA2-256 | -384 | -512, "
                          "SHA3-256 | -384 | -512" },
    PEER_ROWS,
    { "--in FILE",        "read the message from FILE (default: stdin; "
                          "1..2048 bytes)" },
    { "--hex",            "print the MAC as lowercase hex (default: base64)" },
    { "--raw",            "ONLY the raw MAC bytes on stdout" },
};
static const hem_cmd_option OPT_MAC_VERIFY[] = {
    { "--mac BYTES",      "the MAC (required): b64:<mac gen's output>, "
                          "hex:<--hex>, file:<--raw file>" },
    { "--hash H",         "with a peer (required): SHA2-256 | -384 | -512, "
                          "SHA3-256 | -384 | -512" },
    PEER_ROWS,
    { "--in FILE",        "read the message from FILE (default: stdin; "
                          "1..2048 bytes)" },
};
/* implements: REQ-TOOL-059 .. 063 - cipher. The peer options are ecdh's;
 * --hkdf-ctx is not --info: the device puts its own label before it. */
#define DERIVE_ROWS \
    PEER_ROWS,                                                              \
    { "--hkdf-ctx BYTES", "with a peer: appended to the device's HKDF info " \
                          "label, 0..128 bytes (not \"encedo-...\")" },       \
    { "--salt BYTES",     "with a peer: the HKDF salt, 0..128 bytes" }
static const hem_cmd_option OPT_CIPHER_ENCRYPT[] = {
    { "--alg ALG",        "the cipher (required): AES128|192|256-CBC (NOT "
                          "authenticated), -GCM, CHACHA20-POLY1305" },
    DERIVE_ROWS,
    { "--aad BYTES",      "GCM / ChaCha20-Poly1305: additional data, 0..256 "
                          "bytes (give it again to decrypt)" },
    { "--in FILE",        "read the plaintext from FILE (default: stdin; "
                          "1..2048 bytes)" },
    { "--out FILE",       "write the envelope here (overwritten; default: "
                          "stdout)" },
};
static const hem_cmd_option OPT_CIPHER_DECRYPT[] = {
    { "--in FILE",        "read the envelope from FILE (default: stdin)" },
    { "--ct FILE",        "instead: a foreign raw ciphertext (with --alg, --iv, "
                          "--tag), 1..2064 bytes" },
    { "--alg ALG",        "with --ct: the cipher (the seven selectors of "
                          "cipher encrypt)" },
    { "--iv BYTES",       "with --ct: CBC 16 bytes, GCM 12 (or 16), "
                          "ChaCha20-Poly1305 12" },
    { "--tag BYTES",      "with --ct: the 16-byte tag (GCM / "
                          "ChaCha20-Poly1305)" },
    DERIVE_ROWS,
    { "--aad BYTES",      "the encrypting side's additional data (GCM / "
                          "ChaCha20-Poly1305)" },
    { "--out FILE",       "write the plaintext here: new file only, "
                          "owner-only (recommended)" },
};
static const hem_cmd_option OPT_CIPHER_WRAP[] = {
    { "--alg AES128|AES192|AES256", "the KEK size (default AES256; a stored "
                          "KEK must be of this size)" },
    DERIVE_ROWS,
    { "--iv BYTES",       "the 8-byte RFC 3394 initial value (default "
                          "A6A6A6A6A6A6A6A6)" },
    { "--in FILE",        "read the key material from FILE (default: stdin; "
                          "16..2048 bytes, whole 8-byte blocks)" },
    { "--out FILE",       "write the raw blob here (overwritten)" },
    { "--hex",            "print lowercase hex (default: base64)" },
    { "--raw",            "ONLY the raw blob on stdout" },
};
static const hem_cmd_option OPT_CIPHER_UNWRAP[] = {
    { "--alg AES128|AES192|AES256", "the KEK size (default AES256), as "
                          "for the wrap" },
    DERIVE_ROWS,
    { "--iv BYTES",       "the wrap's 8-byte RFC 3394 initial value (default "
                          "A6A6A6A6A6A6A6A6)" },
    { "--in FILE",        "read the blob from FILE (default: stdin): raw, or "
                          "wrap's base64 line" },
    { "--out FILE",       "write the key material here: new file only, "
                          "owner-only (recommended)" },
    { "--hex",            "print lowercase hex (default: base64)" },
    { "--raw",            "ONLY the raw key material on stdout" },
};
/* implements: REQ-TOOL-064 / 065 - attest. */
static const hem_cmd_option OPT_ATTEST_SHOW[] = {
    { "--nonce BYTES",    "the verifier's challenge, 32..64 bytes: the "
                          "genuine token is bound to it" },
};
static const hem_cmd_option OPT_ATTEST_TOKEN[] = {
    { "--aud AUD",        "the verifier's identifier (required), 1..64 "
                          "printable ASCII" },
    { "--nonce BYTES",    "the verifier's challenge, 32..64 bytes (default: "
                          "32 host-random bytes, printed)" },
    { "--metadata",       "with KID: add the key's label and descr" },
    { "--pop METHOD",     "with KID: proof of possession - signature | ecdh "
                          "| kem | hpke" },
    { "--pop-arg FILE",   "the verifier's raw bytes for ecdh (its ephemeral "
                          "public key), kem, hpke (enc)" },
};
/* implements: REQ-TOOL-066 - keys import. */
static const hem_cmd_option OPT_KEYS_IMPORT[] = {
    { "--label LABEL",    "the key label (required, 1..64 printable ASCII)" },
    { "--in FILE",        "read the raw public key from FILE (default: "
                          "stdin; the keys pub --raw form)" },
    { "--mode MODE",      "ECDH | ExDSA | ECDH,ExDSA (SECP*: exactly these "
                          "flags; ED25519: adds ECDH)" },
    { "--descr STR",      "description (raw bytes, max 128; not starting "
                          "EXTAID)" },
};
static const hem_cmd_option OPT_RANDOM[] = {
    { "--raw",            "ONLY raw bytes on stdout (default: lowercase hex)" },
};
/* implements: REQ-TOOL-041 / 042 / 044 / 045 / 046 / 047 - the crypto
 * commands' options; a secret output's file option says "new file only"
 * (REQ-TOOL-038). */
static const hem_cmd_option OPT_HPKE_SEAL[] = {
    { "--x25519-kid KID2", "X-Wing: KID is the MLKEM768 key, KID2 the "
                          "CURVE25519 key (both mode HPKE)" },
    { "--peer-pub FILE",  "an external recipient's raw public key (1..1568 "
                          "bytes, e.g. keys pub --raw)" },
    { "--kem KEM",        "with --peer-pub: DHKEM-P256 | -P384 | -P521 | "
                          "-X25519 | -X448, MLKEM512 | 768 | 1024, X-Wing" },
    { "--kdf KDF",        "HKDF-SHA256 | HKDF-SHA384 | HKDF-SHA512 (default: "
                          "the KEM's)" },
    { "--aead AEAD",      "AES128-GCM | AES256-GCM | CHACHA20-POLY1305 "
                          "(default: the KEM's)" },
    { "--info BYTES",     "the HPKE info, 0..128 bytes (the opener gives the "
                          "same)" },
    { "--aad BYTES",      "the AEAD associated data, 0..256 bytes (the "
                          "opener gives the same)" },
    { "--in FILE",        "read the message from FILE (default: stdin; "
                          "1..2048 bytes)" },
    { "--out FILE",       "write the envelope here (overwrites; default: "
                          "stdout)" },
    { "--enc-out FILE",   "write the raw enc here (with --ct-out; for other "
                          "RFC 9180 libraries)" },
    { "--ct-out FILE",    "write the raw ciphertext || tag here (with "
                          "--enc-out)" },
};
static const hem_cmd_option OPT_HPKE_OPEN[] = {
    { "--x25519-kid KID2", "X-Wing: KID is the MLKEM768 key, KID2 the "
                          "CURVE25519 key (both mode HPKE)" },
    { "--in FILE",        "read the envelope from FILE (default: stdin)" },
    { "--enc FILE",       "a foreign sealer's raw enc, 1..1568 bytes (with "
                          "--ct)" },
    { "--ct FILE",        "its raw ciphertext || tag, 17..2064 bytes (with "
                          "--enc)" },
    { "--kdf KDF",        "with --enc / --ct: the sealing side's (default: "
                          "the KEM's)" },
    { "--aead AEAD",      "with --enc / --ct: the sealing side's (default: "
                          "the KEM's)" },
    { "--info BYTES",     "the sealing side's info, 0..128 bytes" },
    { "--aad BYTES",      "the sealing side's aad, 0..256 bytes" },
    { "--out FILE",       "write the plaintext here: new file only, "
                          "owner-only (default: stdout)" },
};
static const hem_cmd_option OPT_XWING_PUB[] = {
    { "--x25519-kid KID2", "the CURVE25519 key of the pair (required; KID is "
                          "the MLKEM768 key)" },
    { "--hex",            "print lowercase hex (default: base64)" },
    { "--raw",            "ONLY the 1216 raw bytes on stdout" },
};
static const hem_cmd_option OPT_XWING_ENCAPS[] = {
    { "--x25519-kid KID2", "the CURVE25519 key of the pair (required; KID is "
                          "the MLKEM768 key)" },
    { "--ct-out FILE",    "write the raw 1120-byte ciphertext here "
                          "(overwrites) instead of the ct: line" },
    { "--ss-out FILE",    "write the raw shared secret here: new file only, "
                          "owner-only" },
    { "--hex",            "print the line values as lowercase hex (default: "
                          "base64)" },
};
static const hem_cmd_option OPT_XWING_DECAPS[] = {
    { "--x25519-kid KID2", "the CURVE25519 key of the pair (required; KID is "
                          "the MLKEM768 key)" },
    { "--in FILE",        "read the ciphertext from FILE (default: stdin)" },
    { "--out FILE",       "write the raw shared secret here: new file only, "
                          "owner-only" },
    { "--hex",            "print lowercase hex (default: base64)" },
    { "--raw",            "ONLY the 32 raw bytes on stdout" },
};
static const hem_cmd_option OPT_KDF[] = {
    { "--alg ALG",        "HKDF (default; RFC 5869) or SP800-108 (counter "
                          "mode, HMAC PRF)" },
    { "--len N",          "the output length in bytes, 16..128 (default 32)" },
    { "--salt BYTES",     "the HKDF salt, 0..128 bytes (not with SP800-108)" },
    { "--info BYTES",     "the context, 0..128 bytes (not starting "
                          "\"encedo-\")" },
    { "--out FILE",       "write the raw bytes here: new file only, "
                          "owner-only (recommended)" },
    { "--hex",            "print lowercase hex (default: base64)" },
    { "--raw",            "ONLY the raw bytes on stdout" },
};
/* implements: REQ-TOOL-048 / 049 / 050 / 052 - the otp and defrag options.
 * --time is the TOTP time, not the shared --timeout (the mobile wait). */
#define OTP_PARAM_ROWS \
    { "--counter N",      "HOTP with the moving factor N (0..2^53-1); "  \
                          "without it: TOTP" },                           \
    { "--time T|now",     "TOTP at Unix time T or the host clock (default: " \
                          "the device clock; not --timeout)" },           \
    { "--period S",       "TOTP step length, 15..300 s (default 30)" },   \
    { "--digits 6|8",     "code length (default 6)" }
static const hem_cmd_option OPT_OTP_CODE[] = {
    OTP_PARAM_ROWS,
};
static const hem_cmd_option OPT_OTP_VERIFY[] = {
    OTP_PARAM_ROWS,
    { "--window W",       "accept steps T-W..T+W (TOTP) / counters N..N+W "
                          "(HOTP), 0..10 (default 1)" },
    { "--last-step M",    "the step of the last accepted code: a match at or "
                          "before it is exit 4" },
    { "--in FILE",        "read the code from FILE (default: stdin; never an "
                          "argument)" },
};
static const hem_cmd_option OPT_OTP_DERIVE[] = {
    { "--label LABEL",    "label of the new SHA1 key (required, 1..64 "
                          "printable ASCII)" },
    { "--peer-pub FILE",  "the peer's raw public key, 1..67 bytes (the form "
                          "of keys pub --raw)" },
    { "--peer-kid KID2",  "a stored peer key of the parent's curve with ECDH" },
    { "--salt BYTES",     "HKDF salt, 1..128 bytes - one seed per salt" },
    { "--descr STR",      "description (raw bytes, max 128; not starting "
                          "EXTAID)" },
};
static const hem_cmd_option OPT_DEFRAG_START[] = {
    { "--yes",            "skip the y/N question (NOT the hostname asked when "
                          "keys would be lost)" },
    { "--wait",           "block until the device is back (~180 s) and check "
                          "the reclaim finished" },
};
static const hem_cmd_option OPT_EXT_PAIR[] = {
    { "--no-qr",          "print the QR payload JSON instead of the "
                          "terminal QR" },
    { "--notify-url URL", "notification-broker base override" },
};
static const hem_cmd_option OPT_EXT_LOGIN[] = {
    { "--scope S",        "scope to confirm (default system:config)" },
    { "--note STR",       "free text shown in the phone's push UI" },
    { "--timeout SEC",    "wait this long for the answer (default 60)" },
    { "--notify-url URL", "notification-broker base override" },
};
static const hem_cmd_option OPT_LOGS_KEY[] = {
    { "--challenge HEX",  "the challenge to sign, 64..128 hex digits "
                          "(default: 32 random bytes of this host)" },
};
static const hem_cmd_option OPT_REBOOT[] = {
    { "--wait",           "block until the device answers again (~180 s max)" },
};
static const hem_cmd_option OPT_TLS_RECOVER[] = {
    { "--force",          "recover even when the device reports HTTPS up" },
};
static const hem_cmd_option OPT_INIT[] = {
    { "--user NAME",      "cfg.user - the device user identity (required)" },
    { "--email ADDR",     "cfg.email (required)" },
    { "--hostname HOST",  "cfg.hostname, e.g. my.ence.do (required)" },
    { "--ip A.B.C.D/N",   "cfg.ip (default 192.168.7.1/24)" },
    { "--master-file FILE", "one line: the 24 master words or 64 hex digits "
                          "(or EHEM_MASTER_WORDS / EHEM_MASTER_SECRET_HEX)" },
    { "--master-generate","have the SDK create the 24 words; printed ONCE" },
    { "--policy LIST",    "none (default) or a comma list of raw_ecdh_enabled, "
                          "pubkey_in_search, pubkey_in_list - set ONCE; "
                          "raw_ecdh_enabled makes EVERY ECDH key return its "
                          "raw shared secret (weaker key isolation)" },
    { "--storage-mode N", "cfg.storage_mode: 80 81 83 160 161 163 (default 81)" },
    { "--disk0-size N",   "cfg.storage_disk0size in 512-byte SECTORS "
                          "(default: Encedo Manager's - a quarter of the card "
                          "the status reports, in whole GiB; else hem-tool's "
                          "fallback 8388608 = 4 GiB: card size unknown or "
                          "under 2 GiB)" },
    { "--origin O",       "cfg.origin, CORS (default *)" },
    { "--dnsd",           "cfg.dnsd true (default false)" },
    { "--no-trusted-ts",  "cfg.trusted_ts false (default true)" },
    { "--no-trusted-backend", "cfg.trusted_backend false (default true)" },
    { "--no-allow-keysearch", "cfg.allow_keysearch false (default true)" },
    { "--gen-csr",        "ask the device for a TLS CSR (written as PEM)" },
    { "--csr-out FILE",   "write the CSR here instead of printing it" },
    { "--ctx N",          "cfg.ctx opaque context id (default 0)" },
    { "--reboot",         "when the device asks for a reboot, do it and wait" },
};
static const hem_cmd_option OPT_WIPE[] = {
    { "--factory",        "the factory wipe: a PPA also formats its internal "
                          "disk (web UI, TLS files, logs) - for a change of "
                          "owner or a device in a bad state" },
    { "--wait",           "block until the wiped device answers again over "
                          "http:// (~180 s max)" },
};

/* --- per-command exit codes (conformance/exit-codes.json `commands`) ------- */

static const hem_exit_row EX_CERT_INSTALL[] = {
    /* REQ-TOOL-067 "Order", the named exception: asked after the check-in */
    { 2, "an install is needed but no passphrase (after the check-in)" },
    { 3, "no certificate chain delivered and no current serial to compare" },
    { 4, "the check-in handshake itself failed" },
    { 5, "the harvested chain would not parse" },
    { 6, "login / authorization rejected" },
    { 7, "the device rejected the certificate" },
    { 8, "the reboot request failed" },
    { 9, "the device never returned after the reboot" },
};
static const hem_exit_row EX_TLS_RECOVER[] = {
    { 3, "the provisioning cloud delivered no usable bundle" },
    { 4, "the device did not return serving HTTPS" },
};
static const hem_exit_row EX_RECOVERY[] = {
    { 3, "expired certificate, no renewal delivered (one attempt per run)" },
    { 4, "neither https nor http answers, or a bounded wait ran out" },
    { 5, "a TLS failure that is not an expired certificate (hostname, CA)" },
};
static const hem_exit_row EX_KEYS_TYPES[] = {
    { 2, "unknown TYPE (the valid names are printed)" },
};
static const hem_exit_row EX_HPKE_OPEN[] = {
    { 3, "the message did not open: ct, enc, info, aad, kdf / aead or key "
         "differ from the sealing side" },
};
static const hem_exit_row EX_VERIFY[] = {
    { 3, "the signature is not valid for this key and message (the device's "
         "verdict, or an ECDSA half longer than the key's curve)" },
};
static const hem_exit_row EX_ECDH[] = {
    { 3, "the device refused the raw shared secret: no raw_ecdh_enabled "
         "policy, no ECDH_RAW key mode (use --hash / --hkdf)" },
};
static const hem_exit_row EX_MAC_VERIFY[] = {
    { 3, "the MAC does not match (with a peer also: no MAC could be "
         "computed)" },
};
static const hem_exit_row EX_CIPHER_DECRYPT[] = {
    { 3, "the ciphertext did not decrypt: the key, peer, --hkdf-ctx / --salt, "
         "iv, tag, aad or the data differ (CBC: wrong padding)" },
};
static const hem_exit_row EX_CIPHER_UNWRAP[] = {
    { 3, "the RFC 3394 integrity check failed: another KEK, --alg, --iv, "
         "peer, --hkdf-ctx / --salt, or a modified blob" },
};
static const hem_exit_row EX_OTP_VERIFY[] = {
    { 3, "the code does not match within the window" },
    { 4, "--last-step: the code matched a step not after the last accepted "
         "one (a replay)" },
};
static const hem_exit_row EX_DEFRAG_CHECK[] = {
    { 3, "the report shows a key-storage fault: records failing their check "
         "or broken key-chain ranges" },
};
static const hem_exit_row EX_DEFRAG_START[] = {
    { 3, "declined at the confirmation (nothing sent)" },
    { 4, "--wait: the device did not answer again in time" },
    { 5, "--wait: back with its key storage locked (status defrag: service) "
         "- only Encedo can recover it" },
};
static const hem_exit_row EX_LOGS_KEY[] = {
    { 3, "the device's proof over the challenge did not verify" },
};
static const hem_exit_row EX_SELFTEST[] = {
    { 3, "the battery ran but the device reports a fault (fls_state != 0)" },
};
static const hem_exit_row EX_EXT_PAIR[] = {
    { 3, "the QR was not scanned in time" },
    { 4, "the device refused the pairing (409: already paired, storage "
         "full, busy)" },
};
static const hem_exit_row EX_EXT_LOGIN[] = {
    { 3, "the push was not answered in time" },
    { 4, "rejected on the phone" },
    { 5, "no paired authenticator (the optional pre-check)" },
};
static const hem_exit_row EX_INIT[] = {
    { 3, "the device is already initialised (409, confirmed by its status)" },
    { 4, "the RTC is still unset after the check-in (403)" },
    { 5, "the configuration was rejected by the device (400)" },
};
static const hem_exit_row EX_WIZARD[] = {
    { 3, "the device is already initialised (409, confirmed by its status)" },
    { 4, "the RTC is still unset after the check-in (403)" },
    { 5, "the configuration was rejected by the device (400)" },
    { 6, "cancelled (end of input, or declined at the summary)" },
};
static const hem_exit_row EX_WIPE[] = {
    { 3, "declined - the typed hostname did not confirm" },
    { 4, "--wait: the device did not answer again after the wipe" },
};

/* implements: REQ-TOOL-038 - the pages of a secret output say how its file
 * is made (the Windows note included). */
static void secret_file_help(FILE *f)
{
    fprintf(f,
            "\nThe secret's file is created new (an existing path is refused)\n"
            "with mode 0600; on Windows it takes its folder's ACL.\n");
}

static void bytes_and_secret_help(FILE *f)
{
    hem_bytes_help(f);
    secret_file_help(f);
}

/* implements: REQ-TOOL-059 .. 063 - the formulas, the envelope, the BYTES
 * rule and (for the secret outputs) the file note. */
static void cipher_enc_help(FILE *f)
{
    hem_cipher_help(f);
    hem_bytes_help(f);
}

static void cipher_dec_help(FILE *f)
{
    hem_cipher_help(f);
    bytes_and_secret_help(f);
}

static void cipher_wrap_help(FILE *f)
{
    hem_cipher_wrap_help(f);
    hem_bytes_help(f);
}

static void cipher_unwrap_help(FILE *f)
{
    hem_cipher_wrap_help(f);
    bytes_and_secret_help(f);
}

/* --- the command table ---------------------------------------------------- */

/* The listing order of the top page (REQ-TOOL-019 / 020): each auth group
 * lists its commands in this order; a family folds at its first member. */
#define N(a) a, (sizeof(a) / sizeof((a)[0]))
#define NONE NULL, 0

static const hem_command COMMANDS[] = {
    { NULL, "status", "status",
      "device status and version",
      "Prints reachability, uptime, temperature, storage state, and the\n"
      "hardware/firmware/bootloader identity. The connection smoke test.\n"
      "Firmware 1.3.x state lines appear only when the device reports them:\n"
      "format (the disk format after an init; other requests wait for\n"
      "\"done\"), fls_state (a self-test failure state), logger, defrag,\n"
      "keystore (audit-log / key-storage faults). It reports on any\n"
      "firmware, then ends with exit 15 when this hem-tool does not support\n"
      "it (below 1.3.0: use hem-tool 1.3.0).",
      HEM_AUTH_NONE, NONE, HEM_SECTION_MAIN, NULL, NONE },

    { NULL, "checkin", "checkin",
      "check-in handshake (refreshes device TLS cert + clock)",
      "Runs the 3-leg device -> Encedo-cloud -> device check-in relay. As\n"
      "firmware side effects this resynchronizes the device clock (the RTC\n"
      "drifts, see KNOWN-ISSUES) and refreshes an expiring TLS certificate.",
      HEM_AUTH_NONE, NONE, HEM_SECTION_MAIN, NULL, NONE },

    { NULL, "init-device",
      "init-device --user U --email E --hostname H [--master-file F | "
      "--master-generate] [--policy LIST] [cfg flags] [--reboot]",
      "personalise an UNINITIALISED device (attended; http:// URL)",
      "Initialises a wiped device the way Encedo Manager does: check-in (sets\n"
      "the RTC), then POST /api/auth/init with the user key derived from the\n"
      "passphrase (EHEM_PASSPHRASE, or asked twice, hidden; it becomes the\n"
      "user password - not a credential here) and the master key from a\n"
      "24-word BIP39 mnemonic (EHEM_MASTER_WORDS, EHEM_MASTER_SECRET_HEX or\n"
      "--master-file; never on the command line). --master-generate creates\n"
      "the words and prints them ONCE - keep them, the master key can never be\n"
      "rotated. --policy is set once (only a wipe changes it): pubkey_in_list\n"
      "lets keys list --pubkey show public keys, pubkey_in_search the same for\n"
      "a key search, raw_ecdh_enabled makes EVERY ECDH key return its raw\n"
      "shared secret (without it only keys of mode ECDH_RAW do) - weaker key\n"
      "isolation. cfg defaults are the Manager's (ip 192.168.7.1/24,\n"
      "storage-mode 81, trust flags on, dnsd off, origin *), disk0-size too:\n"
      "a quarter of the card a status read reports, in whole GiB (2097152\n"
      "sectors each); with the card size unknown or under 2 GiB, hem-tool's\n"
      "fallback 8388608 sectors (4 GiB). Waits for the post-init disk format;\n"
      "with --reboot a format that never ends withholds the reboot (exit 16).\n"
      "Next: restore HTTPS with tls-recover. The CSR of --gen-csr is written\n"
      "as PEM.",
      HEM_AUTH_NONE, N(OPT_INIT), HEM_SECTION_MAIN, NULL, N(EX_INIT) },

    { NULL, "init-wizard", "init-wizard",
      "initialise a device step by step, every setting explained",
      "Walks you through initialising an UNINITIALISED device (use its\n"
      "http:// URL): one explained prompt per setting with Encedo Manager's\n"
      "default, the passphrase hidden and typed twice, the master secret as\n"
      "24 new words shown once and checked by re-typing three of them (or an\n"
      "existing mnemonic typed in), a summary you confirm by typing the\n"
      "hostname - then exactly what init-device does, asking before the\n"
      "reboot, the device policy asked as three yes/no questions. Only the\n"
      "firmware check and a status read (the card size behind init-device's\n"
      "disk0-size default) reach the device before that confirmation; only\n"
      "--url / EHEM_URL comes from outside (init-device's flags are refused,\n"
      "EHEM_PASSPHRASE / EHEM_MASTER_WORDS / EHEM_MASTER_SECRET_HEX\n"
      "ignored).",
      HEM_AUTH_NONE, NONE, HEM_SECTION_MAIN, NULL, N(EX_WIZARD) },

    { "keys", "list", "keys list [--pubkey]",
      "list every key, protected device keys marked [PROTECTED]",
      "Walks the whole key repository (read-only) and prints each key as\n"
      "kid, label, and type flags; device TLS material, system records and\n"
      "paired phones are marked [PROTECTED]. --pubkey adds each key's\n"
      "public key when the device policy pubkey_in_list is set (init-device\n"
      "--policy); otherwise a note says the device returned none.",
      HEM_AUTH_BEARER, N(OPT_KEYS_LIST), HEM_SECTION_MAIN, NULL, NONE },

    { "keys", "pub", "keys pub KID [--hex | --raw]",
      "print a key's public material and typed metadata",
      "Fetches one key by its 32-hex-char KID (read-only) and prints the\n"
      "public material (base64 by default) plus the classified type\n"
      "metadata. Symmetric keys have no public material (still exit 0).",
      HEM_AUTH_BEARER, N(OPT_KEYS_PUB), HEM_SECTION_MAIN, NULL, NONE },

    { "keys", "gen", "keys gen TYPE --label LABEL [--descr STR] [--mode MODE]",
      "generate a key of TYPE on the device",
      "Generates a key of TYPE (listed below; TYPE goes to the device verbatim\n"
      "and the device validates it) and prints the new key id. For NIST-P/K\n"
      "curves the tool defaults --mode to " HEM_KEYS_GEN_NIST_MODE " (firmware 1.3.x gives\n"
      "a key created without a mode no usage flag). The label and descr\n"
      "limits are checked first. A full key storage is the device-state\n"
      "exit 16.",
      HEM_AUTH_BEARER, N(OPT_KEYS_GEN), HEM_SECTION_MAIN,
      hem_keytypes_print_gen_list, NONE },

    { "keys", "import", "keys import TYPE --label LABEL [--in FILE] [--mode "
      "MODE] [--descr STR]",
      "store an external PUBLIC key (no private or symmetric import)",
      "Stores one external public key of TYPE (SECP256R1/384R1/521R1/256K1,\n"
      "CURVE25519, CURVE448, ED25519, ED448, MLKEM512/768/1024, MLDSA44/65/87;\n"
      "the device validates it) and prints its new KID. The key is the RAW\n"
      "bytes keys pub --raw prints for that type (SECP*: compressed SEC1 of\n"
      "33 / 49 / 67 bytes; X25519 32; sizes: hem-tool keys types TYPE) - not\n"
      "PEM: openssl pkey -pubin -in k.pem -outform DER | tail -c 32 > x25519.raw\n"
      "for X25519 / Ed25519. A SECP* key without --mode gets no usage flag:\n"
      "verify needs ExDSA, ecdh --peer-kid and the cipher / mac peers ECDH.\n"
      "There is no private-key or symmetric-key import. The device keeps one\n"
      "copy per key (KID = SHA-1 of the bytes): the same key again is the\n"
      "device-state exit 16. HTTPS only.",
      HEM_AUTH_BEARER, N(OPT_KEYS_IMPORT), HEM_SECTION_MAIN, NULL, NONE },

    { "keys", "types", "keys types [TYPE]",
      "explain the key types the device creates (local, no device)",
      "Prints every key type `keys gen` can create - grouped by what the key\n"
      "is for (sign, key agreement, encrypt / wrap, MAC / KDF, OTP seed,\n"
      "post-quantum KEM and signature) with its public-key and exact raw\n"
      "signature sizes, the modes it takes, the --mode default of `keys gen`\n"
      "and the matching commands - or only TYPE's entry. Local\n"
      "documentation: no device, no credentials, works offline.",
      HEM_AUTH_NONE, NONE, HEM_SECTION_MAIN, NULL, N(EX_KEYS_TYPES) },

    { "keys", "rm", "keys rm (--all | --label-prefix P)... [--dry-run] [--yes]",
      "delete keys, protected keys guarded by an exact-label YES ritual",
      "Deletes the selected keys. Bulk selection NEVER touches protected\n"
      "keys (TLS material, system records, paired phones); removing one\n"
      "requires naming its exact label and typing the literal YES at a\n"
      "per-key prompt - --yes is deliberately ignored for them. The space of\n"
      "deleted keys is reused after a reclaim (hem-tool defrag).",
      HEM_AUTH_BEARER, N(OPT_KEYS_RM), HEM_SECTION_MAIN, NULL, NONE },

    { "keys", "update", "keys update KID [--label LABEL] [--descr STR] [--yes]",
      "change a key's label and/or descr (protected keys guarded)",
      "Changes only the fields given: --label, --descr (\"\" removes it), or\n"
      "both; at least one is required. Changing a PROTECTED key needs the\n"
      "per-key YES ritual; system records are read-only and a pairing's\n"
      "descr cannot change (exit 16).",
      HEM_AUTH_BEARER, N(OPT_KEYS_UPDATE), HEM_SECTION_MAIN, NULL, NONE },

    { NULL, "sign", "sign KID [--alg ALG] [--in FILE] [--sigctx STR] "
      "[--deterministic] [--p1363] [--hex | --raw]",
      "sign a message with a device key (ECDSA, EdDSA, ML-DSA)",
      "Signs a message (stdin or --in FILE, max 2048 bytes) with the device\n"
      "key KID and prints the signature (base64 by default). The device\n"
      "hashes internally; --alg picks the selector, else the key's type\n"
      "decides (ML-DSA keys: pure ML-DSA). ECDSA prints DER; --p1363 the raw\n"
      "r || s. HashML-DSA-* takes the digest, ML-DSA-mu the 64-byte mu.",
      HEM_AUTH_BEARER, N(OPT_SIGN), HEM_SECTION_MAIN, NULL, NONE },

    { NULL, "verify", "verify KID --sig BYTES [--alg ALG] [--in FILE] "
      "[--sigctx STR] [--p1363]",
      "check a signature with a device key (ECDSA, EdDSA, ML-DSA)",
      "Has the device check one signature over one message (stdin or --in\n"
      "FILE, the bytes sign read) with the key KID - a key pair, or a public\n"
      "key imported with the ExDSA mode (an ML-DSA key: any with a public\n"
      "part) - and reports the verdict: `signature: valid` and exit 0, or\n"
      "`signature: NOT valid` and exit 3. --sig takes every form sign prints:\n"
      "  hem-tool sign KID --in m > s.txt; hem-tool verify KID --in m --sig\n"
      "  b64:\"$(cat s.txt)\"   (or hex:<sign --hex>, file:<the sign --raw file>)\n"
      "ECDSA: DER by default (sign's form, OpenSSL's), converted to the raw\n"
      "r || s by the key's curve size; --p1363 for a raw r || s. --alg,\n"
      "--sigctx and the message must be the signing ones; omitted, --alg\n"
      "comes from the key's type (one more read on the same login). HTTPS only.",
      HEM_AUTH_BEARER, N(OPT_VERIFY), HEM_SECTION_MAIN, hem_bytes_help,
      N(EX_VERIFY) },

    { NULL, "random", "random N [--raw]",
      "read N bytes (1..8192) of the device's random generator",
      "Reads N bytes from the device's random generator (SDK REQ-OPS-010:\n"
      "one request, no key) as lowercase hex, or raw with --raw. The bytes\n"
      "are the output of the device's DRBG seeded from its TRNG - not raw\n"
      "TRNG samples; the device writes no audit entry for them. --kid was\n"
      "removed in hem-tool 2.0 (the device random needs no key).",
      HEM_AUTH_BEARER, N(OPT_RANDOM), HEM_SECTION_MAIN, NULL, NONE },

    { NULL, "ecdh", "ecdh KID (--peer-kid KID2 | --peer-pub FILE) [--hash H | "
      "--hkdf ALG [--salt BYTES] [--info BYTES] [--len N]] [--out FILE | --hex "
      "| --raw]",
      "ECDH with a device key: raw secret, its hash, or HKDF output",
      "Has the device run ECDH between its private key KID (P-256 / -384 /\n"
      "-521, secp256k1, X25519, X448 with ECDH; Ed25519 with ECDH) and one\n"
      "peer, and prints one of:\n"
      "  (default)  the raw shared secret Z (32 / 48 / 66 / 56 bytes) - ONLY\n"
      "             when the device policy has raw_ecdh_enabled (set at\n"
      "             init-device, see hem-tool config) or KID was made with\n"
      "             --mode ECDH_RAW; otherwise the device refuses: exit 3\n"
      "  --hash H   a digest of Z (any ECDH key)\n"
      "  --hkdf ALG RFC 5869 HKDF over Z inside the device with --salt,\n"
      "             --info (as is) and --len; Z never leaves it (any ECDH key)\n"
      "Every output is SECRET key material: prefer --out FILE (a new\n"
      "owner-only file); on a terminal a warning comes first. HTTPS only.",
      HEM_AUTH_BEARER, N(OPT_ECDH), HEM_SECTION_MAIN, bytes_and_secret_help,
      N(EX_ECDH) },

    { "mac", "gen", "mac gen KID [--hash H] [--peer-kid KID2 | --peer-pub "
      "FILE] [--in FILE] [--hex | --raw]",
      "HMAC a message with a device key",
      "Has the device compute the HMAC of one message (stdin or --in FILE,\n"
      "1..2048 bytes) and prints the MAC (base64; --hex, --raw). Two keys:\n"
      "  KID alone      a stored HMAC key (SHA2-256 .. SHA3-512); its type\n"
      "                 fixes the hash, so no --hash\n"
      "  KID + a peer   KID is an ECDH private key; the HMAC key is the BARE\n"
      "                 ECDH shared secret (firmware 1.3.1 applies no HKDF), so\n"
      "                 the peer reproduces it with a plain ECDH; --hash needed\n"
      "A failure is the device's 406 whatever the cause (no such key, not an\n"
      "HMAC key, a failed agreement): see hem-tool keys pub KID. HTTPS only.",
      HEM_AUTH_BEARER, N(OPT_MAC_GEN), HEM_SECTION_MAIN, NULL, NONE },

    { "mac", "verify", "mac verify KID --mac BYTES [--hash H] [--peer-kid "
      "KID2 | --peer-pub FILE] [--in FILE]",
      "check a MAC with a device key",
      "Has the device check one MAC over one message (stdin or --in FILE)\n"
      "with the key flow of mac gen - a stored HMAC key, or KID + a peer with\n"
      "--hash - comparing in constant time: `mac: valid` and exit 0, or `mac:\n"
      "NOT valid` and exit 3. --mac takes the three forms mac gen prints\n"
      "(b64:, hex:, file:). With a peer the device also answers \"not valid\"\n"
      "when it could not compute a MAC at all. HTTPS only.",
      HEM_AUTH_BEARER, N(OPT_MAC_VERIFY), HEM_SECTION_MAIN, hem_bytes_help,
      N(EX_MAC_VERIFY) },

    { "cipher", "encrypt", "cipher encrypt KID --alg ALG [--peer-kid KID2 | "
      "--peer-pub FILE [--hkdf-ctx BYTES] [--salt BYTES]] [--aad BYTES] [--in "
      "FILE] [--out FILE]",
      "encrypt with a device AES key or an ECDH-derived key",
      "Has the device encrypt one message (stdin or --in FILE, 1..2048 bytes)\n"
      "and prints the hem-tool cipher envelope (alg, iv, tag, ct; below). The\n"
      "device makes the IV. Two keys:\n"
      "  KID alone      a stored AES key of exactly the cipher's size\n"
      "                 (CHACHA20-POLY1305: an AES256 key)\n"
      "  KID + a peer   KID is an ECDH private key; the key is derived by\n"
      "                 HKDF from the agreement (formula below)\n"
      "CBC is NOT authenticated: a modified ciphertext can decrypt to changed\n"
      "data without an error - prefer AES*-GCM or CHACHA20-POLY1305. Not\n"
      "secret. HTTPS only.",
      HEM_AUTH_BEARER, N(OPT_CIPHER_ENCRYPT), HEM_SECTION_MAIN,
      cipher_enc_help, NONE },

    { "cipher", "decrypt", "cipher decrypt KID [--in FILE | --alg ALG --iv "
      "BYTES [--tag BYTES] --ct FILE] [--peer-kid KID2 | --peer-pub FILE "
      "[--hkdf-ctx BYTES] [--salt BYTES]] [--aad BYTES] [--out FILE]",
      "decrypt with a device AES key or an ECDH-derived key",
      "Has the device decrypt one ciphertext - the envelope of cipher encrypt\n"
      "(--in FILE or stdin), or the raw parts of another encrypter (--ct FILE\n"
      "with --alg, --iv, --tag) - with the key flow of cipher encrypt, and\n"
      "writes the plaintext. The plaintext is SECRET: on stdout (a warning on\n"
      "a terminal) or in a new owner-only --out file. The peer, --hkdf-ctx,\n"
      "--salt and --aad must be the encrypting side's. A ciphertext that does\n"
      "not decrypt (a failed tag, a bad CBC padding) is exit 3 - but a\n"
      "modified CBC ciphertext can also decrypt to changed data. HTTPS only.",
      HEM_AUTH_BEARER, N(OPT_CIPHER_DECRYPT), HEM_SECTION_MAIN,
      cipher_dec_help, N(EX_CIPHER_DECRYPT) },

    { "cipher", "wrap", "cipher wrap KID [--alg AES128|AES192|AES256] "
      "[--peer-kid KID2 | --peer-pub FILE [--hkdf-ctx BYTES] [--salt BYTES]] "
      "[--iv BYTES] [--in FILE] [--out FILE | --hex | --raw]",
      "RFC 3394 key wrap under a device KEK",
      "Has the device wrap one piece of key material (stdin or --in FILE -\n"
      "never the command line; 16..2048 bytes in whole 8-byte blocks) by RFC\n"
      "3394 under a KEK and prints the blob (input + 8 bytes; base64, --hex,\n"
      "--raw, or the raw bytes in --out FILE). The KEK: KID, a stored AES key\n"
      "of exactly the --alg size (default AES256), or with a peer a KEK\n"
      "derived by HKDF (formula below). The unwrapping side needs the same\n"
      "KEK, --alg and --iv. The blob is not secret. HTTPS only.",
      HEM_AUTH_BEARER, N(OPT_CIPHER_WRAP), HEM_SECTION_MAIN, cipher_wrap_help,
      NONE },

    { "cipher", "unwrap", "cipher unwrap KID [--alg AES128|AES192|AES256] "
      "[--peer-kid KID2 | --peer-pub FILE [--hkdf-ctx BYTES] [--salt BYTES]] "
      "[--iv BYTES] [--in FILE] [--out FILE | --hex | --raw]",
      "RFC 3394 unwrap under a device KEK",
      "Has the device unwrap one RFC 3394 blob (stdin or --in FILE: the raw\n"
      "blob, or the base64 line cipher wrap prints) under the KEK selection\n"
      "of cipher wrap and writes the key material - SECRET: base64 on stdout\n"
      "(--hex, --raw; a warning on a terminal) or a new owner-only --out\n"
      "file. A failed RFC 3394 integrity check (another KEK, --alg, --iv,\n"
      "peer, --hkdf-ctx / --salt, a modified blob) is exit 3. HTTPS only.",
      HEM_AUTH_BEARER, N(OPT_CIPHER_UNWRAP), HEM_SECTION_MAIN,
      cipher_unwrap_help, N(EX_CIPHER_UNWRAP) },

    { "hpke", "seal", "hpke seal (KID [--x25519-kid KID2] | --peer-pub FILE "
      "--kem KEM) [--kdf KDF] [--aead AEAD] [--info BYTES] [--aad BYTES] "
      "[--in FILE] [--out FILE | --enc-out FILE --ct-out FILE]",
      "HPKE-seal a message to a device key or an external public key",
      "Seals one message (stdin or --in FILE, 1..2048 bytes) with HPKE (RFC\n"
      "9180, Base mode, single shot) to ONE recipient: the device key KID (a\n"
      "key pair created with --mode HPKE; a public-only key as it is), the\n"
      "X-Wing pair KID + --x25519-kid, or an external public key (--peer-pub\n"
      "with --kem). Prints the hem-tool envelope (8 ASCII lines: the suite,\n"
      "enc, ct) that hpke open reads; --enc-out / --ct-out write the raw enc\n"
      "and ct for another RFC 9180 library instead. Not secret. The opener\n"
      "must give the same --info and --aad: the envelope never carries them.",
      HEM_AUTH_BEARER, N(OPT_HPKE_SEAL), HEM_SECTION_MAIN, hem_bytes_help,
      NONE },

    { "hpke", "open", "hpke open KID [--x25519-kid KID2] [--in FILE | --enc "
      "FILE --ct FILE [--kdf KDF] [--aead AEAD]] [--info BYTES] [--aad BYTES] "
      "[--out FILE]",
      "open an HPKE-sealed message with a device key",
      "Opens one sealed message - the envelope of hpke seal (--in FILE or\n"
      "stdin), or a foreign sealer's raw --enc / --ct with its --kdf /\n"
      "--aead - with the device key KID (or the X-Wing pair), which must be\n"
      "a key pair created with --mode HPKE, and writes the plaintext bytes.\n"
      "The plaintext is SECRET: on stdout (a warning on a terminal) or in a\n"
      "new owner-only --out file. --info and --aad must equal the sealing\n"
      "side's. A message that does not open (tampered, misaddressed, another\n"
      "info / aad) is exit 3.",
      HEM_AUTH_BEARER, N(OPT_HPKE_OPEN), HEM_SECTION_MAIN,
      bytes_and_secret_help, N(EX_HPKE_OPEN) },

    { "xwing", "pub", "xwing pub KID --x25519-kid KID2 [--hex | --raw]",
      "print the X-Wing public key of an MLKEM768 + CURVE25519 key pair",
      "Reads the public keys of the MLKEM768 key KID and the CURVE25519 key\n"
      "KID2 (one login / one push for both) and prints the 1216-byte X-Wing\n"
      "public key pk_M || pk_X - what another X-Wing implementation, or\n"
      "hpke seal --peer-pub --kem X-Wing, encapsulates or seals to. A note\n"
      "on stderr says what the pair serves, from the keys' modes.",
      HEM_AUTH_BEARER, N(OPT_XWING_PUB), HEM_SECTION_MAIN, NULL, NONE },

    { "xwing", "encaps", "xwing encaps KID --x25519-kid KID2 [--ct-out FILE] "
      "[--ss-out FILE] [--hex]",
      "X-Wing encapsulation to an MLKEM768 + CURVE25519 key pair",
      "Has the device run the X-Wing KEM (ML-KEM-768 + X25519) to the pair\n"
      "KID (MLKEM768) + KID2 (CURVE25519 with ECDH; either may be\n"
      "public-only) and prints `ct: <1120-byte ciphertext>` and `ss: <32-byte\n"
      "shared secret>` (base64; --hex). The shared secret is SECRET: a\n"
      "warning on a terminal, or --ss-out writes it to a new owner-only file.\n"
      "A value written to a file is left out of stdout.",
      HEM_AUTH_BEARER, N(OPT_XWING_ENCAPS), HEM_SECTION_MAIN, secret_file_help,
      NONE },

    { "xwing", "decaps", "xwing decaps KID --x25519-kid KID2 [--in FILE] "
      "[--out FILE | --hex | --raw]",
      "X-Wing decapsulation with an MLKEM768 + CURVE25519 key pair",
      "Reads an X-Wing ciphertext (stdin or --in FILE: 1120 raw bytes or\n"
      "their base64, as xwing encaps writes it) and has the device\n"
      "decapsulate it with the MLKEM768 key pair KID (generated in the\n"
      "device, without mode HPKE) and the CURVE25519 key pair KID2 (ECDH).\n"
      "Prints the 32-byte shared secret - SECRET: a warning on a terminal, or\n"
      "a new owner-only --out file. WARNING: success proves nothing about\n"
      "the ciphertext - an altered ML-KEM part still yields a (wrong) secret\n"
      "(implicit rejection); authenticate what you derive from it.",
      HEM_AUTH_BEARER, N(OPT_XWING_DECAPS), HEM_SECTION_MAIN, secret_file_help,
      NONE },

    { NULL, "kdf", "kdf KID [--alg HKDF|SP800-108] [--len N] [--salt BYTES] "
      "[--info BYTES] [--out FILE | --hex | --raw]",
      "derive key material from a device HMAC key (HKDF, SP 800-108)",
      "Has the device derive N bytes (16..128, default 32) from the stored\n"
      "HMAC SHA2-256 / -384 / -512 key KID - HKDF (RFC 5869, the default)\n"
      "or SP800-108 (counter mode, HMAC PRF; no salt) - with the key's hash.\n"
      "The key never leaves the device; the derived bytes are SECRET key\n"
      "material: prefer --out FILE (a new owner-only file); on a terminal a\n"
      "warning comes first.",
      HEM_AUTH_BEARER, N(OPT_KDF), HEM_SECTION_MAIN, bytes_and_secret_help,
      NONE },

    { "otp", "code", "otp code KID [--counter N | [--time T|now] [--period S]] "
      "[--digits 6|8]",
      "print the HOTP / TOTP code of a device SHA1 key",
      "Has the device compute the one-time code of its SHA1 key KID (the seed\n"
      "never leaves it) and prints the code alone on stdout; stderr names the\n"
      "HOTP counter or the TOTP step. --counter N selects HOTP (RFC 4226);\n"
      "without it TOTP (RFC 6238) on the device clock (set by hem-tool\n"
      "checkin), or at --time T, or --time now (the host clock). --time is the\n"
      "TOTP time, not the shared --timeout (the mobile wait). A seed comes\n"
      "from otp derive (one a peer can reproduce) or keys gen SHA1 (random,\n"
      "device-only). Firmware 1.3.1 may misreport a step above 2^31 - 1: keep\n"
      "counters below 2^31. HTTPS only.",
      HEM_AUTH_BEARER, N(OPT_OTP_CODE), HEM_SECTION_MAIN, NULL, NONE },

    { "otp", "verify", "otp verify KID [--counter N | [--time T|now] "
      "[--period S]] [--digits 6|8] [--window W] [--last-step M] [--in FILE]",
      "check a HOTP / TOTP code (read from stdin) with a device SHA1 key",
      "Checks one HOTP / TOTP code against the SHA1 key KID within the window\n"
      "and prints `step: S` (the matching counter or step). The code is read\n"
      "from stdin (a hidden prompt on a terminal) or --in FILE - never from\n"
      "the command line. The device keeps no replay state: a code verifies\n"
      "again while its step stays in the window, so store the printed step\n"
      "and pass it as --last-step next time (a match at or before it is exit\n"
      "4). HOTP looks ahead N..N+W, TOTP accepts T-W..T+W. On firmware 1.3.1\n"
      "keep counter + window below 2^31. HTTPS only.",
      HEM_AUTH_BEARER, N(OPT_OTP_VERIFY), HEM_SECTION_MAIN, NULL,
      N(EX_OTP_VERIFY) },

    { "otp", "derive", "otp derive KID --label LABEL [--peer-pub FILE | "
      "--peer-kid KID2] [--salt BYTES] [--descr STR]",
      "create an OTP seed (SHA1 key) a peer can reproduce",
      "Creates a SHA1 key (a HOTP / TOTP seed) inside the device by the\n"
      "device's documented derivation from the parent KID - an ECDH agreement\n"
      "with the peer (--peer-pub FILE, its raw public key; or --peer-kid KID2,\n"
      "a stored key of that curve), or, without a peer, the secret of an HMAC\n"
      "SHA2-256/384/512 parent - and prints the new key's KID. The device has\n"
      "no symmetric-key import: a derived seed is the one a second party can\n"
      "hold. The parent needs the ECDH flag (an HPKE-only or imported key\n"
      "cannot). HTTPS only.",
      HEM_AUTH_BEARER, N(OPT_OTP_DERIVE), HEM_SECTION_MAIN,
      hem_otp_derive_help, NONE },

    { "attest", "show", "attest show [--nonce BYTES]",
      "the device attestation material and genuine token (UNVERIFIED)",
      "Fetches the device's attestation material and a freshly signed\n"
      "genuine token - bound to --nonce when given (hem-tool checks that\n"
      "binding) - and prints `genuine:`, then `crt:` / `csr:` / `key:` as the\n"
      "device sends them (base64 DER) and, read locally from a crt,\n"
      "`crt-serial:`, `crt-subject-cn:`, `crt-valid:` (structure only).\n"
      "UNVERIFIED: hem-tool checks no signature and no certificate chain -\n"
      "the SDK offers no verification helper; every run says so on stderr.\n"
      "Without --nonce the token can be replayed while valid. Plain http://\n"
      "works; an uninitialised device cannot be asked (exit 1).",
      HEM_AUTH_BEARER, N(OPT_ATTEST_SHOW), HEM_SECTION_MAIN,
      hem_attest_show_help, NONE },

    { "attest", "token", "attest token [KID [--metadata] [--pop METHOD "
      "[--pop-arg FILE]]] --aud AUD [--nonce BYTES]",
      "a signed attestation token for a verifier (UNVERIFIED)",
      "Has the device sign an attestation token (a compact JWS, ES256) for\n"
      "the verifier's --aud and --nonce: about the device and the login, and\n"
      "with KID about that key (--metadata: its label and descr; --pop: a\n"
      "proof that the device holds its private part - signature for SECP*\n"
      "ExDSA / Ed25519 / Ed448 / ML-DSA keys, ecdh / kem / hpke with the\n"
      "verifier's --pop-arg). Prints `jwt:`, the decoded `header:` and\n"
      "`payload:` (JSON, non-ASCII as \\uXXXX) and `nonce:` when hem-tool drew\n"
      "it. UNVERIFIED: hem-tool checks neither the signature, the claims nor\n"
      "the proof; every run says so on stderr. Without KID plain http://\n"
      "works; with KID HTTPS only.",
      HEM_AUTH_BEARER, N(OPT_ATTEST_TOKEN), HEM_SECTION_MAIN,
      hem_attest_token_help, NONE },

    { "logs", "list", "logs list",
      "list audit-log file ids (one per line)",
      "Lists the device audit-log files (PPA builds; an EPA device answers\n"
      "404 / not found). stderr names the total and the current session's\n"
      "file, which is never listed (open - downloadable after the next\n"
      "power-up).",
      HEM_AUTH_BEARER, NONE, HEM_SECTION_MAIN, NULL, NONE },

    { "logs", "get", "logs get ID [--out FILE]",
      "download one audit-log file",
      "Downloads one audit-log file (ID: 8 hex digits) verbatim, binary-safe\n"
      "with --out. Log format v2: a \"# <firmware name>\" line, then one\n"
      "seq|ts|type|result|subject|data|sig line per event, each signed by a\n"
      "per-file Ed25519 key that the file's header line certifies with the\n"
      "device log key (logs key); hem-tool does not verify the file. The\n"
      "current session's file is still open: the device-state exit 16.",
      HEM_AUTH_BEARER, N(OPT_LOGS_GET), HEM_SECTION_MAIN, NULL, NONE },

    { "logs", "key", "logs key [--challenge HEX]",
      "print the log-signing key, proven over a fresh challenge",
      "Sends a challenge (32 random bytes of this host, or --challenge),\n"
      "has the device sign it with its Ed25519 log key, verifies the proof\n"
      "here and prints key / nonce / nonce_signed and the verdict. A proof\n"
      "that does not verify is exit 3. The limit of the proof: it shows the\n"
      "device holds the private half of this key now - not that the key\n"
      "belongs to a genuine Encedo device (that is attestation).",
      HEM_AUTH_BEARER, N(OPT_LOGS_KEY), HEM_SECTION_MAIN, NULL,
      N(EX_LOGS_KEY) },

    { "ext", "list", "ext list",
      "list paired authenticators",
      "Lists the paired phone authenticators (descr starting EXTAID) with\n"
      "their kids; every pairing is a protected key. A mobile login offers\n"
      "only the first 8.",
      HEM_AUTH_BEARER, NONE, HEM_SECTION_MAIN, NULL, NONE },

    { "ext", "login", "ext login [--scope S] [--timeout SEC] [--note STR]",
      "demo of the push-confirm login",
      "Sends a push to the paired phone and blocks for the answer. --scope\n"
      "takes one scope or up to 8 different ones separated by single\n"
      "spaces. Its exit\n"
      "codes 3 / 4 / 5 are this command's historical ones; every OTHER\n"
      "command under --mobile uses the tool-wide 13 = timeout / 14 =\n"
      "rejected.",
      HEM_AUTH_BEARER, N(OPT_EXT_LOGIN), HEM_SECTION_MAIN, NULL, N(EX_EXT_LOGIN) },

    { NULL, "config", "config",
      "print the device configuration and policy (read-only)",
      "Prints the device configuration as the device reports it: identity\n"
      "(hostname, user, instanceid, eid / eid_sign, the secure element), the\n"
      "device policy set at initialisation (none, or raw_ecdh_enabled,\n"
      "pubkey_in_search, pubkey_in_list - only a wipe changes it), the option\n"
      "flags and the network / storage settings (disk0 size in sectors).\n"
      "Read-only: it changes nothing (each read makes the device mint a\n"
      "single-use nonce, harmless).",
      HEM_AUTH_BEARER, NONE, HEM_SECTION_MAIN, NULL, NONE },

    { NULL, "selftest", "selftest",
      "run the device self-test battery",
      "Runs the synchronous self-test battery (~5 s) and prints the result,\n"
      "the runtime tests the CC-mode mask leaves on, and key-repository\n"
      "statistics. A second run while one is going is the device-state\n"
      "exit 16.",
      HEM_AUTH_BEARER, NONE, HEM_SECTION_MAIN, NULL, N(EX_SELFTEST) },

    { "defrag", "check", "defrag check",
      "key-storage reclaim report (read-only)",
      "Prints the key-storage reclaim report. The key storage is an\n"
      "append-only log: a deleted key (keys rm) leaves a hole that is reused\n"
      "only after a reclaim (defrag start) slides the live records down. The\n"
      "check is a dry run - nothing written, nothing logged, safe on a shared\n"
      "device - but the device holds its key-storage lock while it walks the\n"
      "log (key operations wait). Exit 3 when the report shows a key-storage\n"
      "fault.",
      HEM_AUTH_BEARER, NONE, HEM_SECTION_MAIN, NULL, N(EX_DEFRAG_CHECK) },

    { "defrag", "start", "defrag start [--yes] [--wait]",
      "reclaim deleted-key space (REBOOTS the device)",
      "Reads and prints the reclaim report, then - when the storage is\n"
      "reclaimable - asks and requests the reclaim. DISRUPTIVE: the device\n"
      "REBOOTS about 2 s later for every user, and every session token ends;\n"
      "it rewrites its whole key storage at boot, every key keeps its KID,\n"
      "label and material. A reclaim that cannot finish safely locks the key\n"
      "storage until Encedo recovers the device. --yes skips the y/N\n"
      "question but NOT the typed hostname asked when broken key-chain ranges\n"
      "exist (their keys are then lost for good). Nothing reclaimable: exit\n"
      "0, nothing sent. --wait: as reboot --wait, then the outcome.",
      HEM_AUTH_BEARER, N(OPT_DEFRAG_START), HEM_SECTION_MAIN, NULL,
      N(EX_DEFRAG_START) },

    { NULL, "reboot", "reboot [--wait]",
      "reboot the device (DISRUPTIVE)",
      "Reboots the device - DISRUPTIVE: interrupts every user of it. With\n"
      "--wait, polls until the device answers again (a restart is proven by\n"
      "a down-then-back answer or by a lower uptime than before; ~180 s\n"
      "bound). Every session token of every user ends with the reboot.",
      HEM_AUTH_BEARER, N(OPT_REBOOT), HEM_SECTION_MAIN, NULL, NONE },

    { "ext", "pair", "ext pair [--no-qr] [--notify-url URL]",
      "pair the Encedo mobile app (terminal QR)",
      "Pairs the Encedo phone app: renders the pairing QR in the terminal\n"
      "(--no-qr prints the payload JSON), waits for the scan, and completes\n"
      "the registration. Passphrase-ONLY: the device demands sub=\"U\" for\n"
      "pairing changes, so --mobile is rejected here.",
      HEM_AUTH_PASSPHRASE_ONLY, N(OPT_EXT_PAIR), HEM_SECTION_MAIN, NULL,
      N(EX_EXT_PAIR) },

    { NULL, "wipe-device", "wipe-device [--factory] [--wait]",
      "WIPE the device (IRREVERSIBLE; typed-hostname confirmation)",
      "Erases the configuration, the user and master passwords, every key,\n"
      "the paired phones, the TLS records and the device policy, and\n"
      "restarts the device UNINITIALISED. --factory: a PPA also formats its\n"
      "internal disk (the Manager web UI, the TLS files, the audit logs) and\n"
      "answers over http:// only - use it for a change of owner (the new\n"
      "domain must not inherit the old TLS files) or a device in a bad\n"
      "state; the classic wipe stays the default. Prints the device\n"
      "identity and proceeds only when you type its hostname; there is no\n"
      "--yes. Passphrase-ONLY (a config write: sub=\"U\"/\"M\" only).\n"
      "Afterwards: `init-device`.",
      HEM_AUTH_PASSPHRASE_ONLY, N(OPT_WIPE), HEM_SECTION_MAIN, NULL, N(EX_WIPE) },

    { NULL, "recovery", "recovery",
      "diagnose TLS/certificate trouble and run the matching fix",
      "Probes the device and runs exactly the remediation the recorded\n"
      "incidents need: healthy -> one check-in (clock); expired certificate\n"
      "-> ONE check-in, then cert-install (insecure leg; just a reboot when\n"
      "firmware 1.3.1 stored the renewal at that check-in) and a trusted\n"
      "verify (the cloud is tried once per run - rerun later when no renewal\n"
      "came); HTTPS down with http answering -> tls-recover via the\n"
      "provisioning cloud (REBOOTS); nothing is changed on another TLS\n"
      "failure (hostname / CA). Passphrase-ONLY: the install legs are config\n"
      "writes (sub=\"U\"/\"M\"). The building blocks are listed under manual\n"
      "recovery.",
      HEM_AUTH_PASSPHRASE_ONLY, NONE, HEM_SECTION_MAIN, NULL, N(EX_RECOVERY) },

    { NULL, "cert-install", "cert-install [--force]",
      "harvest + install the cloud TLS certificate (REBOOTS)",
      "Harvests the cloud-delivered certificate from the check-in exchange,\n"
      "skips if the device already serves it, else authenticates, installs\n"
      "it (firmware 1.3.1 stores it at the check-in itself; then only a\n"
      "refused one is installed), REBOOTS the device, and verifies. Distinct\n"
      "exit codes per failure mode; runs credential-less up to the 'already\n"
      "current' check.\n"
      "Passphrase-ONLY: the install is a config write, which the firmware\n"
      "allows for sub=\"U\"/\"M\" tokens only - a mobile bearer gets 403.\n"
      "Building block of `recovery`, which picks it when the cert expired.",
      HEM_AUTH_PASSPHRASE_ONLY, N(OPT_CERT_INSTALL), HEM_SECTION_MANUAL_RECOVERY,
      NULL, N(EX_CERT_INSTALL) },

    { NULL, "tls-recover", "tls-recover [--force]",
      "restore HTTPS after an initialisation (DISRUPTIVE)",
      "Restores HTTPS on a device without TLS material (firmware 1.3.x: after\n"
      "an initialisation): fetches a key+cert bundle from the provisioning\n"
      "cloud, installs it, REBOOTS, and polls until HTTPS is back. Run\n"
      "against the device's http:// URL. Passphrase-ONLY: the bundle install\n"
      "is a config write (sub=\"U\"/\"M\" only). Building block of\n"
      "`recovery`, which picks it when HTTPS is down.",
      HEM_AUTH_PASSPHRASE_ONLY, N(OPT_TLS_RECOVER), HEM_SECTION_MANUAL_RECOVERY,
      NULL, N(EX_TLS_RECOVER) },
};

#define COMMAND_COUNT (sizeof(COMMANDS) / sizeof(COMMANDS[0]))

/* The subcommand families (REQ-TOOL-020 rev 5): the folded top-page line and
 * the `help <family>` page (rev 8: the keys / cipher summaries reworded to
 * fit 80 columns). */
static const hem_family FAMILIES[] = {
    { "keys", "device keys" },
    { "logs", "audit-log files and the log-signing key" },
    { "ext",  "paired authenticators; push-confirm login demo" },
    { "hpke", "HPKE (RFC 9180): seal to a key, open in the HEM" },
    { "xwing", "X-Wing KEM on an MLKEM768 + X25519 pair" },
    { "otp",  "HOTP/TOTP with a device SHA1 seed" },
    { "mac",  "HMAC with a device key (stored, or ECDH-derived)" },
    { "cipher", "AES-CBC/GCM, ChaCha20-Poly1305" },
    { "attest", "attestation material and tokens (UNVERIFIED)" },
    { "defrag", "key-storage reclaim report/run (start REBOOTS)" },
};
#define FAMILY_COUNT (sizeof(FAMILIES) / sizeof(FAMILIES[0]))

/* Shared connection/auth options - rendered on the top page (each on its
 * own line, REQ-TOOL-020 rev 7) and pointed at from per-command help;
 * accepted by every command (REQ-TOOL-039). --url documents the REQ-TOOL-017
 * default. */
static const hem_cmd_option SHARED_OPTIONS[] = {
    { "--url URL",        "device base URL (or EHEM_URL; default "
                          HEM_TOOL_DEFAULT_URL ")" },
    { "--cacert FILE",    "verify TLS against this CA/pinned certificate" },
    { "--insecure",       "skip TLS verification (lab use only)" },
    { "--mobile",         "one push per command on the paired phone, no "
                          "passphrase" },
    { "--timeout SEC",    "with --mobile: wait SEC for the answer (default "
                          "60)" },
};
#define SHARED_OPTION_COUNT (sizeof(SHARED_OPTIONS) / sizeof(SHARED_OPTIONS[0]))

/* implements: REQ-TOOL-020 rev 7 - the common exit codes
 * (conformance/exit-codes.json `common`, every code), one row each at the
 * end of the top page. */
static const hem_exit_row COMMON_EXITS[] = {
    { 0,  "success" },
    { 1,  "failure - the message says which (device, cloud or login error)" },
    { 2,  "usage error - refused before anything was sent" },
    { 12, "the SDK's crypto library is missing or not the one it was built "
          "for" },
    { 13, "--mobile: the push was not answered in time" },
    { 14, "--mobile: the push was rejected on the phone" },
    { 15, "device firmware not supported (below 1.3.0: use hem-tool 1.3.0)" },
    { 16, "the device's state forbids it (busy, not initialised, ...) - see "
          "status" },
};
#define COMMON_EXIT_COUNT (sizeof(COMMON_EXITS) / sizeof(COMMON_EXITS[0]))

/* The common exit codes (conformance/exit-codes.json `common`), the closing
 * lines of every per-command page's exit codes. */
#define COMMON_EXITS_LINES \
    "  common: 0 ok, 1 failure, 2 usage, 12 crypto library, 13/14 mobile,\n" \
    "          15 firmware below 1.3.0, 16 device busy/state\n"

/* Options a command no longer (or never) takes, with a pointer instead of
 * the plain "see hem-tool help" (REQ-TOOL-039). */
typedef struct {
    const char *command;   /* full name */
    const char *option;
    const char *pointer;
} removed_option;

static const removed_option REMOVED_OPTIONS[] = {
    { "random", "--kid",
      "removed in hem-tool 2.0: the device random needs no key" },
};
#define REMOVED_OPTION_COUNT (sizeof(REMOVED_OPTIONS) / sizeof(REMOVED_OPTIONS[0]))

/* --- lookups -------------------------------------------------------------- */

const hem_command *hem_registry_commands(size_t *count)
{
    if (count != NULL) {
        *count = COMMAND_COUNT;
    }
    return COMMANDS;
}

const hem_family *hem_registry_families(size_t *count)
{
    if (count != NULL) {
        *count = FAMILY_COUNT;
    }
    return FAMILIES;
}

static const hem_family *find_family(const char *name)
{
    size_t i;
    for (i = 0; i < FAMILY_COUNT; i++) {
        if (strcmp(FAMILIES[i].name, name) == 0) {
            return &FAMILIES[i];
        }
    }
    return NULL;
}

static int is_family(const char *name)
{
    return find_family(name) != NULL;
}

const char *hem_command_name(const hem_command *c, char *buf, size_t n)
{
    if (n == 0) {
        return buf;
    }
    if (c == NULL) {
        buf[0] = '\0';
    } else if (c->family != NULL) {
        snprintf(buf, n, "%s %s", c->family, c->name);
    } else {
        snprintf(buf, n, "%s", c->name);
    }
    return buf;
}

/* "--label LABEL" names "--label": the flag up to its first blank. */
static int flag_is(const char *flag, const char *opt)
{
    size_t n = strcspn(flag, " ");
    return strlen(opt) == n && strncmp(flag, opt, n) == 0;
}

static int in_options(const hem_cmd_option *opts, size_t n, const char *opt)
{
    size_t i;
    for (i = 0; i < n; i++) {
        if (flag_is(opts[i].flag, opt)) {
            return 1;
        }
    }
    return 0;
}

/* implements: REQ-TOOL-039 - a command's option rows (plus the shared ones)
 * ARE the options it accepts: one table for the help and the check. */
int hem_registry_accepts(const hem_command *c, const char *opt)
{
    if (opt == NULL) {
        return 0;
    }
    if (strcmp(opt, "--help") == 0 || strcmp(opt, "-h") == 0 ||
        strcmp(opt, "--version") == 0 ||
        in_options(SHARED_OPTIONS, SHARED_OPTION_COUNT, opt)) {
        return 1;
    }
    return c != NULL && c->option_count > 0 &&
           in_options(c->options, c->option_count, opt);
}

int hem_registry_check_options(const hem_command *c, const char *const *opts,
                               size_t n, FILE *err_in)
{
    FILE *err = (err_in != NULL) ? err_in : stderr;
    char name[48];
    size_t i, k;

    if (c == NULL) {
        return 0;
    }
    hem_command_name(c, name, sizeof name);
    for (i = 0; i < n; i++) {
        const char *pointer = NULL;
        if (hem_registry_accepts(c, opts[i])) {
            continue;
        }
        for (k = 0; k < REMOVED_OPTION_COUNT; k++) {
            if (strcmp(REMOVED_OPTIONS[k].command, name) == 0 &&
                strcmp(REMOVED_OPTIONS[k].option, opts[i]) == 0) {
                pointer = REMOVED_OPTIONS[k].pointer;
            }
        }
        /* init-wizard asks for every value itself (REQ-TOOL-028): an
         * init-device option points there. */
        if (pointer == NULL && c->family == NULL &&
            strcmp(c->name, "init-wizard") == 0 &&
            hem_registry_accepts(hem_registry_find("init-device", NULL),
                                 opts[i])) {
            pointer = "init-wizard asks for every value itself - for a "
                      "scripted run with flags use init-device";
        }
        if (pointer != NULL) {
            fprintf(err, "error: %s is not an option of '%s' - %s\n",
                    opts[i], name, pointer);
        } else {
            fprintf(err, "error: %s is not an option of '%s' - see hem-tool "
                         "help %s\n", opts[i], name, name);
        }
        return 2;
    }
    return 0;
}

const hem_command *hem_registry_find(const char *cmd, const char *subcmd)
{
    size_t i;
    if (cmd == NULL) {
        return NULL;
    }
    for (i = 0; i < COMMAND_COUNT; i++) {
        const hem_command *c = &COMMANDS[i];
        if (c->family == NULL) {
            if (subcmd == NULL && strcmp(c->name, cmd) == 0) {
                return c;
            }
        } else if (subcmd != NULL && strcmp(c->family, cmd) == 0 &&
                   strcmp(c->name, subcmd) == 0) {
            return c;
        }
    }
    return NULL;
}

const char *hem_auth_class_str(hem_auth_class c)
{
    switch (c) {
    case HEM_AUTH_NONE:            return "none";
    case HEM_AUTH_BEARER:          return "any bearer (passphrase or --mobile)";
    case HEM_AUTH_PASSPHRASE_ONLY: return "passphrase only";
    default:                       return "?";
    }
}

/* --- rendering ------------------------------------------------------------ */

static void print_options(FILE *f, const hem_cmd_option *opts, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++) {
        fprintf(f, "  %-18s %s\n", opts[i].flag, opts[i].help);
    }
}

/* The members of `family` in one listing block (section `sec`, class `cls`,
 * -1 = any class). */
static size_t family_members(const char *family, int cls, hem_cmd_section sec)
{
    size_t i, n = 0;
    for (i = 0; i < COMMAND_COUNT; i++) {
        const hem_command *c = &COMMANDS[i];
        if (c->family != NULL && strcmp(c->family, family) == 0 &&
            c->section == sec && (cls < 0 || (int)c->auth == cls)) {
            n++;
        }
    }
    return n;
}

/* One listing block: the commands of auth class `cls` in section `sec`
 * (REQ-TOOL-019: the three auth groups are the MAIN section; the manual
 * recovery section lists its commands regardless of class, `cls` = -1). A
 * family with two or more members in the block folds into ONE line at its
 * first member - the family name, then `a|b|c - <family summary>`; a lone
 * member keeps its full name (REQ-TOOL-020 rev 5). */
static void print_group(FILE *f, int cls, hem_cmd_section sec, const char *header)
{
    size_t i, j;
    fprintf(f, "%s\n", header);
    for (i = 0; i < COMMAND_COUNT; i++) {
        const hem_command *c = &COMMANDS[i];
        char full[48];
        if (c->section != sec || (cls >= 0 && (int)c->auth != cls)) {
            continue;
        }
        if (c->family != NULL && family_members(c->family, cls, sec) >= 2) {
            const hem_family *fam = find_family(c->family);
            int first = 1;
            for (j = 0; j < i; j++) {
                const hem_command *p = &COMMANDS[j];
                if (p->family != NULL && strcmp(p->family, c->family) == 0 &&
                    p->section == sec && (cls < 0 || (int)p->auth == cls)) {
                    first = 0;
                }
            }
            if (!first) {
                continue;
            }
            fprintf(f, "  %-16s ", c->family);
            first = 1;
            for (j = i; j < COMMAND_COUNT; j++) {
                const hem_command *m = &COMMANDS[j];
                if (m->family != NULL && strcmp(m->family, c->family) == 0 &&
                    m->section == sec && (cls < 0 || (int)m->auth == cls)) {
                    fprintf(f, "%s%s", first ? "" : "|", m->name);
                    first = 0;
                }
            }
            fprintf(f, " - %s\n", fam != NULL ? fam->summary : "");
            continue;
        }
        fprintf(f, "  %-16s %s\n", hem_command_name(c, full, sizeof full),
                c->summary);
    }
}

void hem_help_top(FILE *f, const char *version)
{
    size_t i;

    /* REQ-TOOL-025: --version folded into the usage lines. */
    fprintf(f, "hem-tool %s - Encedo HEM device CLI\n"
               "usage: hem-tool [options] <command> [command options]\n"
               "       hem-tool help <command>   (or: <command> --help)"
               "   |   hem-tool --version\n\n",
            version != NULL ? version : "");
    /* REQ-TOOL-020 rev 7: every shared option on its own line;
     * --passphrase was removed in 2.0.0 (rev 6) - the passphrase sources
     * (REQ-TOOL-067) follow the options. */
    fprintf(f, "connection/auth options (every command):\n");
    print_options(f, SHARED_OPTIONS, SHARED_OPTION_COUNT);
    fprintf(f, "  (passphrase: EHEM_PASSPHRASE, else a hidden prompt on the "
               "terminal)\n\n");
    print_group(f, HEM_AUTH_NONE, HEM_SECTION_MAIN,
                "commands needing NO credentials:");
    fputc('\n', f);
    print_group(f, HEM_AUTH_BEARER, HEM_SECTION_MAIN,
                "commands needing a bearer - passphrase or --mobile:");
    fputc('\n', f);
    print_group(f, HEM_AUTH_PASSPHRASE_ONLY, HEM_SECTION_MAIN,
                "commands needing a PASSPHRASE (the device demands sub=\"U\"):");
    fputc('\n', f);
    /* REQ-TOOL-019 rev 2: the building blocks `recovery` drives, run by
     * hand only when you know which one you need (passphrase-only: they
     * write the device config). */
    print_group(f, -1, HEM_SECTION_MANUAL_RECOVERY,
                "manual recovery (building blocks of `recovery`; passphrase):");
    /* REQ-TOOL-020 rev 7 / REQ-TOOL-024 / 031 / 032: every common code,
     * one row each, and the pointer at the per-command pages. */
    fprintf(f, "\nexit codes (every command; its own codes: hem-tool help "
               "<command>):\n");
    for (i = 0; i < COMMON_EXIT_COUNT; i++) {
        fprintf(f, "  %-3d %s\n", COMMON_EXITS[i].code, COMMON_EXITS[i].text);
    }
}

static void print_command_help(FILE *f, const hem_command *c)
{
    size_t i;
    char full[48];

    fprintf(f, "hem-tool %s - %s\n\n", hem_command_name(c, full, sizeof full),
            c->summary);
    fprintf(f, "usage: hem-tool [options] %s\n", c->synopsis);
    fprintf(f, "auth:  %s\n\n", hem_auth_class_str(c->auth));
    fprintf(f, "%s\n", c->details);
    if (c->more != NULL) {
        c->more(f);
    }
    if (c->option_count > 0) {
        fprintf(f, "\noptions:\n");
        print_options(f, c->options, c->option_count);
    }
    /* REQ-TOOL-020 rev 5: the command's own exit codes, then the common
     * ones (conformance/exit-codes.json). */
    fprintf(f, "\nexit codes:\n");
    for (i = 0; i < c->exit_count; i++) {
        fprintf(f, "  %-3d %s\n", c->exits[i].code, c->exits[i].text);
    }
    fprintf(f, COMMON_EXITS_LINES);
    fprintf(f, "\nconnection/auth options are shared - see `hem-tool --help`\n");
    /* REQ-TOOL-020 rev 6 bullet 1: where a login's passphrase comes from
     * (the init pages, auth none, describe their new one themselves). */
    if (c->auth != HEM_AUTH_NONE) {
        fprintf(f, "passphrase: EHEM_PASSPHRASE, else a hidden prompt on the "
                   "terminal\n");
    }
}

static void print_family_help(FILE *f, const char *family)
{
    size_t i;
    const hem_family *fam = find_family(family);
    fprintf(f, "hem-tool %s - %s\n\nsubcommands:\n", family,
            fam != NULL ? fam->summary : "");
    for (i = 0; i < COMMAND_COUNT; i++) {
        const hem_command *c = &COMMANDS[i];
        if (c->family != NULL && strcmp(c->family, family) == 0) {
            fprintf(f, "  %s %-10s %s\n", c->family, c->name, c->summary);
        }
    }
    fprintf(f, "\ndetails: `hem-tool help %s <subcommand>`\n", family);
}

int hem_help_command(FILE *f, const char *cmd, const char *subcmd)
{
    const hem_command *c;
    if (cmd == NULL) {
        return -1;
    }
    c = hem_registry_find(cmd, subcmd);
    if (c != NULL) {
        print_command_help(f, c);
        return 0;
    }
    if (subcmd == NULL && is_family(cmd)) {
        print_family_help(f, cmd);
        return 0;
    }
    return -1;
}

/* --- REQ-TOOL-017: device URL resolution ---------------------------------- */

const char *hem_tool_resolve_url(const char *flag_url, const char *env_url,
                                 FILE *err)
{
    if (flag_url != NULL && flag_url[0] != '\0') {
        return flag_url;
    }
    if (env_url != NULL && env_url[0] != '\0') {
        return env_url;
    }
    fprintf(err != NULL ? err : stderr,
            "notice: no --url/EHEM_URL - using the default device URL "
            HEM_TOOL_DEFAULT_URL "\n");
    return HEM_TOOL_DEFAULT_URL;
}

/* --- REQ-TOOL-068: the device URL's scheme; http:// vs https:// ----------- */

/* Which commands take an http:// URL. The device serves /api/keymgmt/ and
 * /api/crypto/ only over TLS (the SDK refuses such a request on an http://
 * context), so the key and crypto commands refuse an http:// URL before any
 * request; every other command takes it - the way to reach a device without
 * its TLS certificate (uninitialised, wiped, or HTTPS lost). The first rule
 * that matches a command wins; a NULL name covers the whole family. */
typedef enum {
    URL_HTTPS = 0,      /* https:// only */
    URL_HTTPS_KID,      /* https:// only when given a KID (attest token) */
    URL_NONE            /* local: no device, no URL (keys types) */
} url_rule_kind;

typedef struct {
    const char   *family;   /* NULL = a top-level command */
    const char   *name;     /* NULL = every member of `family` */
    url_rule_kind kind;
} url_rule;

static const url_rule URL_RULES[] = {
    { "keys",   "types",  URL_NONE },
    { "keys",   NULL,     URL_HTTPS },
    { NULL,     "sign",   URL_HTTPS },
    { NULL,     "verify", URL_HTTPS },
    { NULL,     "random", URL_HTTPS },
    { NULL,     "ecdh",   URL_HTTPS },
    { NULL,     "kdf",    URL_HTTPS },
    { "mac",    NULL,     URL_HTTPS },
    { "cipher", NULL,     URL_HTTPS },
    { "hpke",   NULL,     URL_HTTPS },
    { "xwing",  NULL,     URL_HTTPS },
    { "otp",    NULL,     URL_HTTPS },
    { "ext",    "list",   URL_HTTPS },   /* a key search */
    { "attest", "token",  URL_HTTPS_KID },
};
#define URL_RULE_COUNT (sizeof(URL_RULES) / sizeof(URL_RULES[0]))

/* The rule of `c`; NULL = http:// and https:// both. */
static const url_rule *url_rule_of(const hem_command *c)
{
    size_t i;
    for (i = 0; i < URL_RULE_COUNT; i++) {
        const url_rule *r = &URL_RULES[i];
        if (r->family == NULL) {
            if (c->family == NULL && strcmp(c->name, r->name) == 0) {
                return r;
            }
        } else if (c->family != NULL && strcmp(c->family, r->family) == 0 &&
                   (r->name == NULL || strcmp(c->name, r->name) == 0)) {
            return r;
        }
    }
    return NULL;
}

int hem_registry_needs_https(const hem_command *c, int with_kid)
{
    const url_rule *r;
    if (c == NULL) {
        return 1;                  /* fail closed */
    }
    r = url_rule_of(c);
    if (r == NULL || r->kind == URL_NONE) {
        return 0;
    }
    return r->kind == URL_HTTPS || with_kid;
}

/* A command's side of the URL rule: 1 = https:// only (with a KID counts:
 * listed as "attest token KID"), 0 = takes http://, -1 = no URL at all. */
static int url_side(const hem_command *c)
{
    const url_rule *r = url_rule_of(c);
    if (r == NULL) {
        return 0;
    }
    if (r->kind == URL_NONE) {
        return -1;
    }
    return 1;
}

/* Every member of `family` that has a URL is on `side`: the family is named
 * once in the list. A KID-only rule keeps its members apart (attest). */
static int family_all_on(const char *family, int side)
{
    size_t i;
    for (i = 0; i < COMMAND_COUNT; i++) {
        const hem_command *c = &COMMANDS[i];
        const url_rule *r;
        if (c->family == NULL || strcmp(c->family, family) != 0) {
            continue;
        }
        r = url_rule_of(c);
        if (r != NULL && r->kind == URL_HTTPS_KID) {
            return 0;
        }
        if (url_side(c) >= 0 && url_side(c) != side) {
            return 0;
        }
    }
    return 1;
}

/* One item of the wrapped list: ", " between items, a new line indented by
 * four when the next would pass column 78. */
static void list_item(FILE *f, const char *item, size_t *col, int *first)
{
    size_t n = strlen(item);
    if (*first) {
        fputs("    ", f);
        *col = 4;
    } else {
        fputc(',', f);
        (*col)++;
        if (*col + 1 + n > 78) {
            fputs("\n   ", f);
            *col = 3;
        }
        fputc(' ', f);
        (*col)++;
    }
    fputs(item, f);
    *col += n;
    *first = 0;
}

/* The commands on `side` (0: take http://, 1: need https://), in registry
 * order, a family whose every member is on that side named once; `attest
 * token` on both sides (without / with a KID). */
static void print_url_side(FILE *f, int side)
{
    size_t i, j, col = 0;
    int first = 1;

    for (i = 0; i < COMMAND_COUNT; i++) {
        const hem_command *c = &COMMANDS[i];
        const url_rule *r = url_rule_of(c);
        int kid_rule = (r != NULL && r->kind == URL_HTTPS_KID);
        char item[64];
        if (url_side(c) < 0 || (!kid_rule && url_side(c) != side)) {
            continue;
        }
        if (c->family != NULL && family_all_on(c->family, side)) {
            int seen = 0;
            for (j = 0; j < i; j++) {
                if (COMMANDS[j].family != NULL &&
                    strcmp(COMMANDS[j].family, c->family) == 0) {
                    seen = 1;
                }
            }
            if (!seen) {
                list_item(f, c->family, &col, &first);
            }
            continue;
        }
        hem_command_name(c, item, sizeof item);
        if (kid_rule) {
            size_t n = strlen(item);
            snprintf(item + n, sizeof item - n, "%s",
                     side ? " KID" : " (without KID)");
        }
        list_item(f, item, &col, &first);
    }
    fputc('\n', f);
}

/* Where http:// is allowed and what for, then the commands that refuse it -
 * both from URL_RULES, the table main.c's refusal reads. */
static void print_http_commands(FILE *f)
{
    fprintf(f, "  http:// is for a device without its TLS certificate "
               "(uninitialised, wiped,\n"
               "  or HTTPS lost) - these commands take it:\n");
    print_url_side(f, 0);
    fprintf(f, "  the key and crypto commands need https://:\n");
    print_url_side(f, 1);
}

/* Case-insensitive prefix test (the scheme only: ASCII). */
static int has_prefix_nocase(const char *s, const char *prefix)
{
    for (; *prefix != '\0'; s++, prefix++) {
        char a = *s;
        if (a >= 'A' && a <= 'Z') {
            a = (char)(a - 'A' + 'a');
        }
        if (a != *prefix) {
            return 0;
        }
    }
    return 1;
}

/* Blank for the URL check: space, tab, CR, LF (a stray one around a URL
 * pasted into hem.env or quoted on the command line). */
static int url_blank(char ch)
{
    return ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n';
}

/* `url` in single quotes, a tab, CR or LF in it shown as \t, \r, \n (a
 * stray line end from hem.env stays on the error line). */
static void put_quoted_url(FILE *f, const char *url)
{
    fputc('\'', f);
    for (; *url != '\0'; url++) {
        if (*url == '\t') {
            fputs("\\t", f);
        } else if (*url == '\r') {
            fputs("\\r", f);
        } else if (*url == '\n') {
            fputs("\\n", f);
        } else {
            fputc(*url, f);
        }
    }
    fputc('\'', f);
}

/* Length of an http(s) scheme, written right or not, at the start of `s`
 * (`n` bytes): "http" or "https" in any case followed by one or more ':' /
 * '/' (`http://`, `http:/`, `https:`, `https//`, `https:///`); 0 when
 * there is none (`httpbin.org` keeps its name). */
static size_t lookalike_scheme(const char *s, size_t n)
{
    size_t k = 0;
    if (n >= 5 && has_prefix_nocase(s, "https") &&
        (s[5] == ':' || s[5] == '/')) {
        k = 5;
    } else if (n >= 4 && has_prefix_nocase(s, "http") &&
               (s[4] == ':' || s[4] == '/')) {
        k = 4;
    } else {
        return 0;
    }
    while (k < n && (s[k] == ':' || s[k] == '/')) {
        k++;
    }
    return k;
}

int hem_tool_check_url(const char *url, const char *source, char **fixed,
                       FILE *err_in)
{
    FILE *err = (err_in != NULL) ? err_in : stderr;
    const char *what = (source != NULL) ? source : "the device URL";
    const char *t, *host = NULL, *reason;
    const char *sep = NULL;
    size_t n, scheme = 0, k, hn = 0;
    int blanks;

    if (fixed != NULL) {
        *fixed = NULL;
    }
    if (url == NULL) {
        url = "";
    }
    /* The URL without blanks around it (t, n): what the scheme is read
     * from and what `give` keeps; the blanks themselves are refused. */
    t = url;
    n = strlen(url);
    while (n > 0 && url_blank(t[0])) {
        t++;
        n--;
    }
    while (n > 0 && url_blank(t[n - 1])) {
        n--;
    }
    blanks = (n != strlen(url));

    if (n >= 8 && has_prefix_nocase(t, "https://")) {
        scheme = 8;
    } else if (n >= 7 && has_prefix_nocase(t, "http://")) {
        scheme = 7;
    }
    /* A host after the scheme: not empty, not a third '/'. */
    if (scheme != 0 && (n == scheme || t[scheme] == '/')) {
        scheme = 0;
    }
    if (scheme != 0 && !blanks) {
        if (strncmp(url, scheme == 8 ? "https://" : "http://", scheme) != 0 &&
            fixed != NULL) {
            char *copy = malloc(n + 1);
            if (copy == NULL) {
                fprintf(err, "error: out of memory\n");
                return 1;
            }
            memcpy(copy, url, n + 1);
            for (k = 0; k < scheme; k++) {
                if (copy[k] >= 'A' && copy[k] <= 'Z') {
                    copy[k] = (char)(copy[k] - 'A' + 'a');
                }
            }
            *fixed = copy;
        }
        return 0;
    }

    /* Refused: the reason, and the host the `give` line keeps. */
    if (scheme != 0) {
        /* a correct URL inside blanks */
        host = t + scheme;
        hn = n - scheme;
        reason = "has blanks around it";
    } else if ((k = lookalike_scheme(t, n)) != 0) {
        size_t w = (k >= 5 && (t[4] == 's' || t[4] == 'S')) ? 5 : 4;
        host = t + k;
        hn = n - k;
        if (hn == 0 && k == w + 3 && memcmp(t + w, "://", 3) == 0) {
            reason = "names no host";
        } else {
            reason = "has a misspelt scheme - https:// or http:// is required";
        }
    } else {
        for (k = 0; k + 3 <= n; k++) {
            if (memcmp(t + k, "://", 3) == 0) {
                sep = t + k;
                break;
            }
        }
        if (sep != NULL && sep != t) {
            host = sep + 3;
            hn = n - (size_t)(sep - t) - 3;
            reason = "- only https:// or http:// is allowed";
        } else {
            host = (sep != NULL) ? sep + 3 : t;
            hn = (sep != NULL) ? n - 3 : n;
            reason = "has no scheme - https:// or http:// is required";
        }
    }
    fprintf(err, "error: %s ", what);
    if (blanks) {
        put_quoted_url(err, url);
    } else {
        fputs(url, err);
    }
    fprintf(err, " %s\n", reason);
    if (hn == 0) {
        fprintf(err, "  give https://<host>\n");
    } else if (scheme != 0) {
        fprintf(err, "  give %.*s%.*s\n", (int)scheme, scheme == 8 ?
                "https://" : "http://", (int)hn, host);
        return 2;                  /* the scheme was right: no http:// note */
    } else {
        fprintf(err, "  give https://%.*s\n", (int)hn, host);
    }
    print_http_commands(err);
    return 2;
}
