# check_ci_workflow.cmake - the rules of the `live` job of
# .github/workflows/c-ci.yml, checked offline on the file as text (comment
# lines - a `#` as the first non-blank - removed first), like the SDK's
# tests/unit/check_ci_workflow.cmake.
#
# verifies: REQ-PKG-005 (draft: the triggers - a dispatch or a c-v* tag push
#           only; the per-event concurrency group; the two policy legs; the
#           hem-playground pin a full 40-hex commit, the one `./dev
#           playground` reads; hem-tool's own init-device initialises the
#           module; `integration` before `disposable`, each failing on a
#           skipped test; neither `disruptive` nor `physical` in CI; the leak
#           check of the passphrase AND the master secret before the upload;
#           fail-fast false, persist-credentials false, contents: read; the
#           live variables in the live job only; none of the flags removed
#           in 2.0.0 (--passphrase, --master-words, --master-secret-hex);
#           no repository secret; no EHEM_TEST_KDF_ITERS - hem-tool derives
#           with the SDK's 600 000 rounds)
#
# Run as a CTest (label `unit`):
#   cmake -DHEM_WORKFLOW=<repo>/.github/workflows/c-ci.yml -P check_ci_workflow.cmake

cmake_minimum_required(VERSION 3.20)

if(NOT DEFINED HEM_WORKFLOW OR NOT EXISTS "${HEM_WORKFLOW}")
  message(FATAL_ERROR "HEM_WORKFLOW not set or missing")
endif()

file(STRINGS "${HEM_WORKFLOW}" _lines)
set(_text "")
foreach(_l IN LISTS _lines)
  if(NOT _l MATCHES "^[ \t]*#")
    string(APPEND _text "${_l}\n")
  endif()
endforeach()

set(_bad "")
# Functions, not macros: a macro would re-parse the `${{ ... }}` of a needle.
function(require _what _needle)
  string(FIND "${_text}" "${_needle}" _at)
  if(_at LESS 0)
    list(APPEND _bad "${_what}: '${_needle}' not found")
    set(_bad "${_bad}" PARENT_SCOPE)
  endif()
endfunction()
function(forbid _what _regex)
  if(_text MATCHES "${_regex}")
    list(APPEND _bad "${_what}: '${_regex}' present")
    set(_bad "${_bad}" PARENT_SCOPE)
  endif()
endfunction()

# The live job and its triggers.
string(FIND "${_text}" "\n  live:\n" _live)
if(_live LESS 0)
  message(FATAL_ERROR "c-ci.yml has no `live` job")
endif()
string(SUBSTRING "${_text}" ${_live} -1 _job)
require("trigger" "if: github.event_name == 'workflow_dispatch' || startsWith(github.ref, 'refs/tags/c-v')")
require("concurrency" "group: c-ci-\${{ github.event_name }}-\${{ github.ref }}")
require("policy leg none" "policy: 'none'")
require("policy leg all" "policy: 'raw_ecdh_enabled,pubkey_in_search,pubkey_in_list'")
require("init" "build/hem-tool --url http://test.localhost init-device")
require("init policy" "--policy '\${{ matrix.policy }}'")
require("init master" "--master-file \"$RUNNER_TEMP/pg/master\"")
require("leak gate" "steps.leak.outcome == 'success'")
require("fail-fast" "fail-fast: false")
require("credentials" "persist-credentials: false")
require("permissions" "permissions:\n      contents: read")
require("leak: master" "for secret in pass master; do")

# The pin: one full commit of encedo/hem-playground.
string(REGEX MATCHALL "\n[ \t]+ref:[ \t]+[0-9a-f]+[ \t]*\n" _refs "${_job}")
list(LENGTH _refs _nrefs)
if(NOT _nrefs EQUAL 1)
  list(APPEND _bad "the live job pins ${_nrefs} refs (want exactly one)")
elseif(NOT _refs MATCHES "ref:[ \t]+[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][ \t]*\n")
  list(APPEND _bad "the hem-playground pin is not a full 40-hex commit")
endif()

# The labels: integration, then disposable; each step fails on a skip.
string(FIND "${_job}" "-L integration" _it)
string(FIND "${_job}" "-L disposable" _dp)
if(_it LESS 0 OR _dp LESS 0 OR NOT _it LESS _dp)
  list(APPEND _bad "the live job must run -L integration, then -L disposable")
endif()
string(REGEX MATCHALL "grep -F -e '\\*\\*\\*Skipped' -e '\\(Skipped\\)'" _skips "${_job}")
list(LENGTH _skips _nskips)
if(NOT _nskips EQUAL 2)
  list(APPEND _bad "${_nskips} skip checks in the live job (want 2: integration, disposable)")
endif()
forbid("CI runs no disruptive / physical label" "-L (disruptive|physical)")
forbid("no repository secret" "secrets\\.")
forbid("hem-tool derives at 600 000 rounds" "EHEM_TEST_KDF_ITERS")
# The live variables: in the live job only.
foreach(_v EHEM_TEST_URL EHEM_ALLOW_DISRUPTIVE EHEM_TEST_DISPOSABLE)
  string(FIND "${_text}" "${_v}" _at)
  if(_at GREATER_EQUAL 0 AND _at LESS _live)
    list(APPEND _bad "${_v} appears outside the live job")
  endif()
endforeach()
# The upload after the leak check.
string(FIND "${_job}" "id: leak" _leak)
string(FIND "${_job}" "actions/upload-artifact" _up)
if(_leak LESS 0 OR _up LESS 0 OR NOT _leak LESS _up)
  list(APPEND _bad "the upload must follow the leak check")
endif()
# Secrets only through the environment / files: the flags removed in 2.0.0.
forbid("removed flags" "--(passphrase|master-words|master-secret-hex)[ =\n]")

if(_bad)
  string(REPLACE ";" "\n  " _msg "${_bad}")
  message(FATAL_ERROR "c-ci.yml breaks the live-job rules:\n  ${_msg}")
endif()
message(STATUS "c-ci.yml live job: rules hold")
