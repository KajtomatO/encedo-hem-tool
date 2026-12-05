# Integration tests (label `integration`). A live device; skipped unless
# EHEM_TEST_URL is set (and, for every test here, EHEM_TEST_PASSPHRASE).
# They mutate EHEMTEST-prefixed keys only and remove them, pass or fail.
# Each drives the hem-tool CORE in-process (hem-tool-core, the code main()
# calls) through the shared harness tests/support/hem_live.h; the policy-
# dependent outcomes are asserted per the device's policy (read through the
# `config` call), so a module of any policy runs every test - the CI `live`
# job runs them on the policies none and
# raw_ecdh_enabled,pubkey_in_search,pubkey_in_list (REQ-PKG-005).

# REQ-TOOL-010: live hardware-RNG harvest + the tool's transient-key hygiene.
hem_add_live_test(test_random_live integration SOURCES test_random_live.c CMOCKA)

# REQ-TOOL-006: live `keys rm --label-prefix` on EHEMTEST keys.
hem_add_live_test(test_keys_rm_live integration SOURCES test_keys_rm_live.c CMOCKA)

# REQ-TOOL-004 / 007 / 009 / 011 / 036 / 066: keys gen / list [--pubkey] /
# pub / update / import.
hem_add_live_test(test_keys_live integration SOURCES test_keys_live.c CMOCKA)

# REQ-TOOL-008 / 055: sign + verify round trips.
hem_add_live_test(test_sign_verify_live integration SOURCES test_sign_verify_live.c CMOCKA)

# REQ-TOOL-041 .. 046: hpke seal / open, xwing pub / encaps / decaps.
hem_add_live_test(test_kem_live integration SOURCES test_kem_live.c CMOCKA)

# REQ-TOOL-047 .. 050: kdf, otp code / verify / derive.
hem_add_live_test(test_kdf_otp_live integration SOURCES test_kdf_otp_live.c CMOCKA)

# REQ-TOOL-056 .. 058: ecdh (the raw secret per policy), mac gen / verify.
hem_add_live_test(test_ecdh_mac_live integration SOURCES test_ecdh_mac_live.c CMOCKA)

# REQ-TOOL-059 .. 063: cipher encrypt / decrypt / wrap / unwrap.
hem_add_live_test(test_cipher_live integration SOURCES test_cipher_live.c CMOCKA)

# REQ-TOOL-064 / 065: attest show / token.
hem_add_live_test(test_attest_live integration SOURCES test_attest_live.c CMOCKA)

# REQ-TOOL-001 / 012 / 013 / 051 / 053 / 054: status, config, selftest,
# defrag check, logs list / key.
hem_add_live_test(test_system_live integration SOURCES test_system_live.c CMOCKA)
