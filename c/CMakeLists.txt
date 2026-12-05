# hem-tool — the Encedo HEM device CLI, C implementation.
# implements: REQ-PKG-001
#
# Built against the Encedo HEM C SDK (libencedo-hem) in one of two ways:
#   HEM_TOOL_SDK_MODE=submodule  sdk/ (a git submodule pinned to the SDK release
#                                tag in cmake/sdk-version.cmake) is built from
#                                source and linked statically — the development
#                                and test build: the tests reach the SDK's
#                                hidden test seams and its fake transport.
#   HEM_TOOL_SDK_MODE=package    find_package(encedo-hem) of an installed SDK
#                                package of the SAME version — the release build
#                                (scripts/release/package.sh); no tests.
# Either way hem-tool itself uses the SDK's public API only (REQ-PKG-002).

cmake_minimum_required(VERSION 3.20)

project(hem-tool
  VERSION 2.0.0
  DESCRIPTION "Encedo HEM device CLI"
  LANGUAGES C)

include(GNUInstallDirs)
include(${CMAKE_CURRENT_SOURCE_DIR}/cmake/sdk-version.cmake)   # HEM_TOOL_SDK_VERSION, HEM_TOOL_SDK_TAG
if(NOT HEM_TOOL_SDK_VERSION MATCHES "^[0-9]+\\.[0-9]+\\.[0-9]+$")
  message(FATAL_ERROR "cmake/sdk-version.cmake: HEM_TOOL_SDK_VERSION '${HEM_TOOL_SDK_VERSION}' is not X.Y.Z")
endif()
if(NOT HEM_TOOL_SDK_TAG MATCHES "^${HEM_TOOL_SDK_VERSION}(-rc[1-9][0-9]*)?$")
  message(FATAL_ERROR
    "cmake/sdk-version.cmake: HEM_TOOL_SDK_TAG '${HEM_TOOL_SDK_TAG}' is not "
    "${HEM_TOOL_SDK_VERSION} or ${HEM_TOOL_SDK_VERSION}-rcN")
endif()

set(CMAKE_C_STANDARD 99)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)
if(MSVC)
  set(HEM_WARNING_FLAGS /W4 /WX)
else()
  set(HEM_WARNING_FLAGS -Wall -Wextra -Werror)
endif()

set(HEM_TOOL_SDK_MODE "submodule" CACHE STRING
  "How the SDK is consumed: submodule (sdk/ built from source) | package (find_package of an installed encedo-hem)")
set_property(CACHE HEM_TOOL_SDK_MODE PROPERTY STRINGS submodule package)
option(HEM_TOOL_BUILD_TESTS "Build the test suite (submodule mode only)" ON)

# The SDK forces Debug when no build type is set; decide here first so both
# projects agree.
if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE Debug CACHE STRING "Build type (Debug, Release, RelWithDebInfo, MinSizeRel)" FORCE)
endif()

set(HEM_SDK_DIR ${CMAKE_CURRENT_SOURCE_DIR}/sdk)

# ./dev --asan passes the SDK's EHEM_SANITIZE: its add_compile_options /
# add_link_options are scoped to sdk/, so hem-tool's own targets (and every
# test executable linking the instrumented SDK) take the same flags here.
if(EHEM_SANITIZE AND NOT MSVC)
  add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer)
  add_link_options(-fsanitize=address,undefined)
endif()

if(HEM_TOOL_SDK_MODE STREQUAL "submodule")
  if(NOT EXISTS ${HEM_SDK_DIR}/CMakeLists.txt)
    message(FATAL_ERROR
      "sdk/ is empty — run `git submodule update --init` (the SDK is pinned at v${HEM_TOOL_SDK_TAG}).")
  endif()
  # The SDK's switches as normal variables (CMP0077 — they shadow the SDK's
  # option() defaults): no shared library, no SDK test suite, but the SDK's
  # test support as the target ehem::test-support (SDK REQ-BUILD-011: the fake
  # transport and the simulated authenticator; its crypto reference code stays
  # out - no hem-tool test names a crypto backend). The crypto backend defaults
  # to the one the released hem-tool ships with; -DEHEM_CRYPTO_BACKEND=wolfssl
  # still works for the CI leg that keeps the other backend honest.
  set(BUILD_TESTING OFF)
  set(EHEM_BUILD_SHARED OFF)
  set(EHEM_BUILD_STATIC ON)
  set(EHEM_BUILD_TEST_SUPPORT ${HEM_TOOL_BUILD_TESTS})
  set(EHEM_TEST_SUPPORT_CRYPTO_REF OFF)
  set(EHEM_CRYPTO_BACKEND "openssl" CACHE STRING "SDK crypto backend: wolfssl | openssl")
  add_subdirectory(sdk EXCLUDE_FROM_ALL)
  get_directory_property(_hem_sdk_version DIRECTORY sdk DEFINITION PROJECT_VERSION)
  if(NOT _hem_sdk_version STREQUAL HEM_TOOL_SDK_VERSION)
    message(FATAL_ERROR
      "sdk/ is encedo-hem ${_hem_sdk_version} but cmake/sdk-version.cmake pins "
      "${HEM_TOOL_SDK_VERSION} (tag v${HEM_TOOL_SDK_TAG}) — move the submodule "
      "(`git -C sdk fetch --tags && git -C sdk checkout v${HEM_TOOL_SDK_TAG}`) or update the pin.")
  endif()
  # The version cannot tell an rc from the final release; the submodule's tag
  # can. A checkout whose commit does not carry the pinned tag but carries
  # another is refused; one on no tag (a developer trying an SDK commit) or
  # without git only warns. Every tag on the commit counts - an rc promoted
  # unchanged carries both v<X.Y.Z>-rcN and v<X.Y.Z>, and `describe` names
  # only one of them. CI checks the tag too.
  find_package(Git QUIET)
  if(GIT_FOUND AND EXISTS ${HEM_SDK_DIR}/.git)
    execute_process(COMMAND ${GIT_EXECUTABLE} -C ${HEM_SDK_DIR} tag --points-at HEAD
      OUTPUT_VARIABLE _hem_sdk_tags OUTPUT_STRIP_TRAILING_WHITESPACE
      RESULT_VARIABLE _hem_sdk_tag_rc ERROR_QUIET)
    string(REPLACE "\r" "" _hem_sdk_tags "${_hem_sdk_tags}")
    string(REPLACE "\n" ";" _hem_sdk_tags "${_hem_sdk_tags}")
    if(NOT _hem_sdk_tag_rc EQUAL 0 OR _hem_sdk_tags STREQUAL "")
      message(WARNING "sdk/ is not checked out at a tag (the pin is v${HEM_TOOL_SDK_TAG})")
    elseif(NOT "v${HEM_TOOL_SDK_TAG}" IN_LIST _hem_sdk_tags)
      message(FATAL_ERROR
        "sdk/ is at ${_hem_sdk_tags} but cmake/sdk-version.cmake pins v${HEM_TOOL_SDK_TAG} — "
        "`git -C sdk checkout v${HEM_TOOL_SDK_TAG}` or update the pin.")
    endif()
  endif()
  set(HEM_SDK encedo-hem-static)
else()
  find_package(encedo-hem ${HEM_TOOL_SDK_VERSION} EXACT CONFIG REQUIRED)
  set(HEM_SDK encedo-hem::encedo-hem-static)
  if(HEM_TOOL_BUILD_TESTS)
    message(STATUS "hem-tool: package mode — the test suite needs the SDK source (submodule mode); tests OFF")
    set(HEM_TOOL_BUILD_TESTS OFF)
  endif()
endif()

# --- hem-tool-core: every command, shared by the CLI and its tests ----------
set(HEM_TOOL_CORE_SOURCES
  src/attest_cmd.c
  src/bytes_arg.c
  src/cert_install.c
  src/cipher_cmd.c
  src/cmd_io.c
  src/config_cmd.c
  src/defrag_cmd.c
  src/ecdh_cmd.c
  src/ext_cmd.c
  src/hpke_cmd.c
  src/init_cmd.c
  src/kdf_cmd.c
  src/keys.c
  src/keys_import.c
  src/keytypes.c
  src/logs.c
  src/mac_cmd.c
  src/osrand.c
  src/otp_cmd.c
  src/prompt.c
  src/random.c
  src/reboot_cmd.c
  src/recover.c
  src/recovery.c
  src/registry.c
  src/restart_wait.c
  src/secret_out.c
  src/selftest.c
  src/sign.c
  src/startup.c
  src/status_cmd.c
  src/tool_auth.c
  src/verify_cmd.c
  src/wipe.c
  src/wizard.c
  src/xwing_cmd.c
  # Project Nayuki's QR encoder, vendored verbatim (src/vendor/qrcodegen/VENDORED.md).
  src/vendor/qrcodegen/qrcodegen.c)

add_library(hem-tool-core STATIC ${HEM_TOOL_CORE_SOURCES})
target_include_directories(hem-tool-core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_link_libraries(hem-tool-core PUBLIC ${HEM_SDK})
target_compile_definitions(hem-tool-core PUBLIC HEM_TOOL_VERSION_STRING="${PROJECT_VERSION}")
target_compile_options(hem-tool-core PRIVATE ${HEM_WARNING_FLAGS})
if(WIN32)
  # osrand.c: BCryptGenRandom (the host random source of `logs key`).
  target_link_libraries(hem-tool-core PUBLIC bcrypt)
endif()

add_executable(hem-tool src/main.c)
target_link_libraries(hem-tool PRIVATE hem-tool-core)
target_compile_options(hem-tool PRIVATE ${HEM_WARNING_FLAGS})

install(TARGETS hem-tool RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})

if(HEM_TOOL_BUILD_TESTS)
  enable_testing()
  add_subdirectory(tests)
endif()
