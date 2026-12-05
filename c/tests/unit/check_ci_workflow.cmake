# check_ci_workflow.cmake - the rules of the live CI job: the reusable
# workflow .github/workflows/c-live.yml and its two callers, c-ci.yml and
# c-release.yml, checked offline on the files as text (comment lines - a `#`
# as the first non-blank - removed first), like the SDK's
# tests/unit/check_ci_workflow.cmake.
#
# verifies: REQ-PKG-005 (draft: c-live.yml is called only (`on:
#           workflow_call` alone), reads contents only, declares no
#           concurrency and depends on no trigger of its own; the two
#           policy legs; the hem-playground pin a full 40-hex commit, the
#           one `./dev playground` reads; hem-tool's own init-device
#           initialises the module; `integration` before `disposable`, each
#           failing on a skipped test; neither `disruptive` nor `physical`
#           in CI; the leak check of the passphrase AND the master secret
#           before the upload; fail-fast false, persist-credentials false,
#           contents: read; no repository secret; no EHEM_TEST_KDF_ITERS -
#           hem-tool derives with the SDK's 600 000 rounds. The callers:
#           c-ci.yml's `live` calls it on a dispatch only and keeps the
#           per-event concurrency group; c-release.yml's `live` calls it on
#           c-v* tags and its `release` needs [linux, windows, live], the
#           only job that may write; each caller calls c-live.yml exactly
#           once; both callers read contents only and pass no secret. The
#           live job has no `if:` and neither c-live.yml nor c-release.yml
#           has a `continue-on-error`, so a red leg fails the call. The live variables and labels appear in
#           c-live.yml only; none of the flags removed in 2.0.0
#           (--passphrase, --master-words, --master-secret-hex) in any of
#           the three; and the release waiting for the live job - the
#           criterion of REQ-PKG-003 rev 5, a draft revision in
#           workplan/T2-proposal/revised/)
#
# Run as a CTest (label `unit`):
#   cmake -DHEM_CI_WORKFLOW=<repo>/.github/workflows/c-ci.yml
#         -DHEM_LIVE_WORKFLOW=<repo>/.github/workflows/c-live.yml
#         -DHEM_RELEASE_WORKFLOW=<repo>/.github/workflows/c-release.yml
#         -P check_ci_workflow.cmake

cmake_minimum_required(VERSION 3.20)

foreach(_f HEM_CI_WORKFLOW HEM_LIVE_WORKFLOW HEM_RELEASE_WORKFLOW)
  if(NOT DEFINED ${_f} OR NOT EXISTS "${${_f}}")
    message(FATAL_ERROR "${_f} not set or missing")
  endif()
endforeach()

# The file as text, comment lines removed.
function(read_workflow _path _out)
  file(STRINGS "${_path}" _lines)
  set(_t "")
  foreach(_l IN LISTS _lines)
    if(NOT _l MATCHES "^[ \t]*#")
      string(APPEND _t "${_l}\n")
    endif()
  endforeach()
  set(${_out} "${_t}" PARENT_SCOPE)
endfunction()

# One job of a text: its `  <name>:` line and every following line indented
# by four or more (or blank); empty when the job is missing.
function(job_block _text _name _out)
  set(_b "")
  string(FIND "${_text}" "\n  ${_name}:\n" _at)
  if(_at GREATER_EQUAL 0)
    string(SUBSTRING "${_text}" ${_at} -1 _rest)
    string(REGEX MATCH "^\n  ${_name}:\n(    [^\n]*\n|[ \t]*\n)*" _b "${_rest}")
  endif()
  set(${_out} "${_b}" PARENT_SCOPE)
endfunction()

set(_bad "")
# Functions, not macros: a macro would re-parse the `${{ ... }}` of a needle.
# _where names the text in the message; _text is the text itself.
function(require _where _text _what _needle)
  string(FIND "${_text}" "${_needle}" _at)
  if(_at LESS 0)
    list(APPEND _bad "${_where}: ${_what}: '${_needle}' not found")
    set(_bad "${_bad}" PARENT_SCOPE)
  endif()
endfunction()
function(forbid _where _text _what _regex)
  if(_text MATCHES "${_regex}")
    list(APPEND _bad "${_where}: ${_what}: '${_regex}' present")
    set(_bad "${_bad}" PARENT_SCOPE)
  endif()
endfunction()

read_workflow("${HEM_CI_WORKFLOW}" _ci)
read_workflow("${HEM_LIVE_WORKFLOW}" _lv)
read_workflow("${HEM_RELEASE_WORKFLOW}" _rel)

# --- c-live.yml: the reusable workflow and its job ---------------------------

job_block("${_lv}" live _job)
if(_job STREQUAL "")
  message(FATAL_ERROR "c-live.yml has no `live` job")
endif()
set(_w "c-live.yml")
require(${_w} "${_lv}" "called only" "\non:\n  workflow_call:\n")
forbid(${_w} "${_lv}" "no trigger but workflow_call"
  "\n  (push|pull_request|pull_request_target|workflow_dispatch|workflow_run|schedule|release|repository_dispatch):")
require(${_w} "${_lv}" "workflow permissions" "\npermissions:\n  contents: read\n")
forbid(${_w} "${_lv}" "no write permission" ": write")
# A group here is resolved with the caller's context; one equal to the
# caller's deadlocks. The caller's own group governs the run.
forbid(${_w} "${_lv}" "no concurrency in the called workflow" "concurrency:")
# In a called workflow these are the caller's: the job must not branch on them.
forbid(${_w} "${_lv}" "no dependence on the trigger" "github\\.(event_name|ref)")
# The callers decide when it runs; a job-level `if:` (4 spaces - the steps'
# are at 8) could skip every leg, and a skipped call does not fail the caller.
forbid(${_w} "${_job}" "the live job has no if: (the callers decide)" "\n    if:")
# A failing leg must fail the call: the release needs it.
forbid(${_w} "${_lv}" "a live failure fails the call" "continue-on-error")
require(${_w} "${_job}" "policy leg none" "policy: 'none'")
require(${_w} "${_job}" "policy leg all" "policy: 'raw_ecdh_enabled,pubkey_in_search,pubkey_in_list'")
require(${_w} "${_job}" "init" "build/hem-tool --url http://test.localhost init-device")
require(${_w} "${_job}" "init policy" "--policy '\${{ matrix.policy }}'")
require(${_w} "${_job}" "init master" "--master-file \"$RUNNER_TEMP/pg/master\"")
require(${_w} "${_job}" "leak gate" "steps.leak.outcome == 'success'")
require(${_w} "${_job}" "fail-fast" "fail-fast: false")
require(${_w} "${_job}" "credentials" "persist-credentials: false")
require(${_w} "${_job}" "job permissions" "permissions:\n      contents: read")
require(${_w} "${_job}" "leak: master" "for secret in pass master; do")

# The pin: one full commit of encedo/hem-playground.
string(REGEX MATCHALL "\n[ \t]+ref:[ \t]+[0-9a-f]+[ \t]*\n" _refs "${_lv}")
list(LENGTH _refs _nrefs)
if(NOT _nrefs EQUAL 1)
  list(APPEND _bad "c-live.yml: pins ${_nrefs} refs (want exactly one)")
elseif(NOT _refs MATCHES "ref:[ \t]+[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][ \t]*\n")
  list(APPEND _bad "c-live.yml: the hem-playground pin is not a full 40-hex commit")
endif()

# The labels: integration, then disposable; each step fails on a skip.
string(FIND "${_job}" "-L integration" _it)
string(FIND "${_job}" "-L disposable" _dp)
if(_it LESS 0 OR _dp LESS 0 OR NOT _it LESS _dp)
  list(APPEND _bad "c-live.yml: the live job must run -L integration, then -L disposable")
endif()
string(REGEX MATCHALL "grep -F -e '\\*\\*\\*Skipped' -e '\\(Skipped\\)'" _skips "${_job}")
list(LENGTH _skips _nskips)
if(NOT _nskips EQUAL 2)
  list(APPEND _bad "c-live.yml: ${_nskips} skip checks in the live job (want 2: integration, disposable)")
endif()
# The upload after the leak check.
string(FIND "${_job}" "id: leak" _leak)
string(FIND "${_job}" "actions/upload-artifact" _up)
if(_leak LESS 0 OR _up LESS 0 OR NOT _leak LESS _up)
  list(APPEND _bad "c-live.yml: the upload must follow the leak check")
endif()
# The live variables: inside the live job, nowhere else in c-live.yml.
string(REPLACE "${_job}" "\n" _outside "${_lv}")
foreach(_v EHEM_TEST_URL EHEM_ALLOW_DISRUPTIVE EHEM_TEST_DISPOSABLE)
  string(FIND "${_outside}" "${_v}" _at)
  if(_at GREATER_EQUAL 0)
    list(APPEND _bad "c-live.yml: ${_v} appears outside the live job")
  endif()
endforeach()

# --- The callers: each calls c-live.yml exactly once ------------------------

# A second caller on another trigger would run the legs twice on a tag (or on
# a push); only the `live` jobs below are checked for their `if:`.
foreach(_p "c-ci.yml;_ci" "c-release.yml;_rel")
  list(GET _p 0 _w)
  list(GET _p 1 _var)
  string(REGEX MATCHALL "uses:[^\n]*c-live\\.yml" _calls "${${_var}}")
  list(LENGTH _calls _ncalls)
  if(NOT _ncalls EQUAL 1)
    list(APPEND _bad "${_w}: ${_ncalls} jobs call c-live.yml (want exactly one, `live`)")
  endif()
endforeach()

# --- c-ci.yml: the dispatch caller -------------------------------------------

set(_w "c-ci.yml")
require(${_w} "${_ci}" "concurrency" "group: c-ci-\${{ github.event_name }}-\${{ github.ref }}")
job_block("${_ci}" live _call)
if(_call STREQUAL "")
  list(APPEND _bad "c-ci.yml: no `live` job (the caller of c-live.yml)")
else()
  require(${_w} "${_call}" "live calls c-live.yml" "\n    uses: ./.github/workflows/c-live.yml\n")
  require(${_w} "${_call}" "live on a dispatch only" "\n    if: github.event_name == 'workflow_dispatch'\n")
  require(${_w} "${_call}" "live permissions" "\n    permissions:\n      contents: read\n")
  forbid(${_w} "${_call}" "no secret to the live job" "secrets")
endif()

# --- c-release.yml: the tag caller and the release that waits for it --------

set(_w "c-release.yml")
require(${_w} "${_rel}" "workflow permissions" "\npermissions:\n  contents: read\n")
job_block("${_rel}" live _call)
if(_call STREQUAL "")
  list(APPEND _bad "c-release.yml: no `live` job (the caller of c-live.yml)")
else()
  require(${_w} "${_call}" "live calls c-live.yml" "\n    uses: ./.github/workflows/c-live.yml\n")
  require(${_w} "${_call}" "live on c-v tags" "\n    if: startsWith(github.ref, 'refs/tags/c-v')\n")
  require(${_w} "${_call}" "live permissions" "\n    permissions:\n      contents: read\n")
  forbid(${_w} "${_call}" "no secret to the live job" "secrets")
endif()
job_block("${_rel}" release _pub)
if(_pub STREQUAL "")
  list(APPEND _bad "c-release.yml: no `release` job")
else()
  require(${_w} "${_pub}" "release waits for live" "\n    needs: [linux, windows, live]\n")
  require(${_w} "${_pub}" "release on c-v tags" "\n    if: startsWith(github.ref, 'refs/tags/c-v')\n")
  require(${_w} "${_pub}" "release writes" "\n    permissions:\n      contents: write")
endif()
# A job that continues on error counts as a success in `needs`.
forbid(${_w} "${_rel}" "a failing build leg blocks the release" "continue-on-error")
# The release job is the only writer.
string(REGEX MATCHALL ": write" _writes "${_rel}")
list(LENGTH _writes _nwrites)
string(FIND "${_pub}" ": write" _pw)
if(NOT _nwrites EQUAL 1 OR _pw LESS 0)
  list(APPEND _bad "c-release.yml: ${_nwrites} write permissions (want 1, in the release job)")
endif()

# --- All three: the live labels, variables and secrets stay in c-live.yml ----

foreach(_p "c-ci.yml;_ci" "c-release.yml;_rel")
  list(GET _p 0 _w)
  list(GET _p 1 _var)
  set(_t "${${_var}}")
  forbid(${_w} "${_t}" "the live labels run in c-live.yml only" "-L (integration|disposable)")
  foreach(_v EHEM_TEST_URL EHEM_TEST_PASSPHRASE EHEM_ALLOW_DISRUPTIVE EHEM_TEST_DISPOSABLE EHEM_TEST_CACERT)
    forbid(${_w} "${_t}" "the live variables are in c-live.yml only" "${_v}")
  endforeach()
endforeach()
foreach(_p "c-ci.yml;_ci" "c-live.yml;_lv" "c-release.yml;_rel")
  list(GET _p 0 _w)
  list(GET _p 1 _var)
  set(_t "${${_var}}")
  forbid(${_w} "${_t}" "CI runs no disruptive / physical label" "-L (disruptive|physical)")
  forbid(${_w} "${_t}" "hem-tool derives at 600 000 rounds" "EHEM_TEST_KDF_ITERS")
  # Secrets only through the environment / files: the flags removed in 2.0.0.
  forbid(${_w} "${_t}" "removed flags" "--(passphrase|master-words|master-secret-hex)[ =\n]")
endforeach()
forbid("c-ci.yml" "${_ci}" "no repository secret" "secrets\\.")
forbid("c-live.yml" "${_lv}" "no repository secret" "secrets[.:]")

if(_bad)
  string(REPLACE ";" "\n  " _msg "${_bad}")
  message(FATAL_ERROR "the live-job workflow rules are broken:\n  ${_msg}")
endif()
message(STATUS "c-live.yml, c-ci.yml, c-release.yml: live-job rules hold")
