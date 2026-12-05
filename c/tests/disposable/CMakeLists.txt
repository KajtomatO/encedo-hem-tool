# Disposable-class live tests (label `disposable`; REQ-PKG-004 rev 3 -
# draft): reboot, reclaim, wipe and re-initialise a module THE RUN CREATED.
# Each passes the SDK's REQ-TEST-010 guard (c/sdk tests/support/
# disposable_env.h, through hem_disposable.h: EHEM_TEST_DISPOSABLE exactly
# 1, the host of EHEM_TEST_URL a loopback host by libcurl's URL parser, no
# proxy variable applying to it, then a -sim firmware) before its first
# request, else it skips (exit 77). In CI they run last in the `live` job
# (REQ-PKG-005), in a `ctest -L disposable` of their own; locally `./dev
# test disposable` (refused for a non-loopback URL). Serial (RUN_SERIAL), in
# this order: the reboot, the reclaim, the classic wipe, the factory wipe -
# each wipe re-initialises the module with hem-tool's own init-device, the
# leg's passphrase and policy.
#
# The guard parses the URL with libcurl: the SDK found it (find_package in
# its own directory scope), so it is looked up again here.
if(NOT TARGET CURL::libcurl)
  find_package(CURL REQUIRED)
endif()

# REQ-TOOL-014: reboot --wait.
hem_add_live_test(test_reboot_disposable disposable
  SOURCES test_reboot_disposable.c CMOCKA CURL)

# REQ-TOOL-051 / 052: defrag check + defrag start --yes --wait.
hem_add_live_test(test_defrag_disposable disposable
  SOURCES test_defrag_disposable.c CMOCKA CURL)

# REQ-TOOL-022 / 035 + REQ-TOOL-021 / 034: wipe-device --wait (classic,
# then --factory), each followed by init-device over http:// and the checks.
hem_add_live_test(test_wipe_classic_disposable disposable
  SOURCES test_wipe_disposable.c CMOCKA CURL)
target_compile_definitions(test_wipe_classic_disposable PRIVATE HD_WIPE_FACTORY=0)
hem_add_live_test(test_wipe_factory_disposable disposable
  SOURCES test_wipe_disposable.c CMOCKA CURL)
target_compile_definitions(test_wipe_factory_disposable PRIVATE HD_WIPE_FACTORY=1)

foreach(_t test_reboot_disposable test_defrag_disposable
           test_wipe_classic_disposable test_wipe_factory_disposable)
  target_include_directories(${_t} PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
endforeach()
