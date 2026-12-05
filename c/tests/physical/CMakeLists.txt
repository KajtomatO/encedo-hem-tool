# Physical-device tests (label `physical`; REQ-PKG-004 rev 3 - draft). A
# physical module only, attended, NEVER in CI: what a virtual HEM cannot do
# (the playground's cloud delivers no certificate and refuses the `tls`
# config). Gated on EHEM_TEST_URL + EHEM_ALLOW_DISRUPTIVE=1 (exit 77 = skip
# otherwise); a -sim firmware is skipped with the reason. `./dev test
# physical` runs it.

# REQ-TOOL-003: live cert-install (harvest -> skip-if-current -> install ->
# reboot -> verify) through the real hem-tool cert-install code path.
hem_add_live_test(test_cert_install_live physical SOURCES test_cert_install_live.c)
