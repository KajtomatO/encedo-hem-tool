# Test wiring. CTest labels partition the suites (the SDK's policy, carried
# over; REQ-PKG-004 rev 3 - draft):
#   ctest -L unit         offline, always run (every CI leg)
#   ctest -L integration  a live device, gated on EHEM_TEST_URL (+ the
#                         passphrase); EHEMTEST keys only; the CI `live` job
#                         runs it on a module the job created (REQ-PKG-005)
#   ctest -L disruptive   a live device the operator owns, mutated / rebooted;
#                         gated on EHEM_TEST_URL + EHEM_ALLOW_DISRUPTIVE=1
#                         (no test carries it at present)
#   ctest -L disposable   init / wipe / reboot / defrag of a module THE RUN
#                         CREATED: the SDK's REQ-TEST-010 guard
#                         (disposable_env.h: EHEM_TEST_DISPOSABLE=1, a
#                         loopback host, no proxy, a -sim firmware) before
#                         any request; last in the CI `live` job
#   ctest -L physical     a physical device only (cert-install: the cloud
#                         must deliver a certificate); attended, never in CI
#
# implements: REQ-PKG-004

# --- cmocka (unit-test framework) -----------------------------------------
find_package(cmocka CONFIG QUIET)
if(NOT TARGET cmocka::cmocka)
  find_package(PkgConfig QUIET)
  if(PkgConfig_FOUND)
    pkg_check_modules(CMOCKA IMPORTED_TARGET QUIET cmocka)
    if(TARGET PkgConfig::CMOCKA)
      add_library(cmocka::cmocka ALIAS PkgConfig::CMOCKA)
    endif()
  endif()
endif()
if(NOT TARGET cmocka::cmocka)
  message(FATAL_ERROR
    "cmocka not found — install it (sdk/scripts/install-deps-linux.sh / .ps1) "
    "or set CMAKE_PREFIX_PATH to a cmocka install.")
endif()

# --- the SDK's test support: ehem::test-support ---------------------------
# The submodule build switches it on (c/CMakeLists.txt; SDK REQ-BUILD-011,
# crypto reference code off): the fake transport the unit tests inject through
# ehem_options.transport and the simulated authenticator, with the include
# paths the tests need - the SDK's internal headers (the hidden test seams:
# proto_auth.h, proto_ext.h, crypto_shim.h, ejwt.h, transport.h, json.h) and
# tests/support (fake_transport.h, fixtures/, integration_env.h,
# ehem_test_keys.h). It links the static SDK, which is what makes the
# hidden-visibility seams reachable (REQ-PKG-001).
if(NOT TARGET ehem::test-support)
  message(FATAL_ERROR "the SDK did not define ehem::test-support (EHEM_BUILD_TEST_SUPPORT)")
endif()

# hem_add_unit_test(<name> SOURCES a.c ...): offline, label `unit`.
function(hem_add_unit_test name)
  cmake_parse_arguments(A "" "" "SOURCES" ${ARGN})
  add_executable(${name} ${A_SOURCES})
  target_link_libraries(${name} PRIVATE hem-tool-core ehem::test-support cmocka::cmocka)
  target_compile_options(${name} PRIVATE ${HEM_WARNING_FLAGS})
  add_test(NAME ${name} COMMAND ${name})
  set_tests_properties(${name} PROPERTIES LABELS unit)
endfunction()

# The bound of one live test binary, seconds (the SDK's EHEM_LIVE_TEST_TIMEOUT).
set(HEM_LIVE_TEST_TIMEOUT 300)

# hem_add_live_test(<name> <label> SOURCES a.c ... [CMOCKA] [CURL]): a
# real-device test; the test's main() exits 77 (skip) when its gate is not
# met. The include path has the SDK's tests/support (integration_env.h,
# ehem_test_keys.h, disposable_env.h) and this tree's tests/support
# (hem_live.h). RUN_SERIAL: the live tests share one device and the
# EHEMTEST label prefix (a sweep in one must not meet another's keys).
# CURL: the REQ-TEST-010 guard's URL parser (disposable_env.h).
function(hem_add_live_test name label)
  cmake_parse_arguments(A "CMOCKA;CURL" "" "SOURCES" ${ARGN})
  add_executable(${name} ${A_SOURCES})
  target_link_libraries(${name} PRIVATE hem-tool-core)
  if(A_CMOCKA)
    target_link_libraries(${name} PRIVATE cmocka::cmocka)
  endif()
  if(A_CURL)
    target_link_libraries(${name} PRIVATE CURL::libcurl)
  endif()
  target_include_directories(${name} PRIVATE
    ${HEM_SDK_DIR}/tests/support ${PROJECT_SOURCE_DIR}/tests/support)
  target_compile_options(${name} PRIVATE ${HEM_WARNING_FLAGS})
  add_test(NAME ${name} COMMAND ${name})
  set_tests_properties(${name} PROPERTIES
    LABELS ${label}
    SKIP_RETURN_CODE 77
    TIMEOUT ${HEM_LIVE_TEST_TIMEOUT}
    RUN_SERIAL TRUE)
endfunction()

add_subdirectory(unit)
add_subdirectory(integration)
add_subdirectory(disposable)
add_subdirectory(physical)
