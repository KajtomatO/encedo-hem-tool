# check_conformance_sync.cmake — the C implementation agrees with the shared
# conformance vectors (conformance/*.json, REQ-TOOL-030):
#   qr-payload.json   every vector's `hash` is asserted by a test of this build —
#                     the tool's own (tests/unit/test_ext_tool.c: the pass-through
#                     of the scripted request) or the SDK's known-answer test of
#                     the function that composes the payload (sdk/tests/unit/
#                     test_notify.c at the pinned SDK version);
#   exit-codes.json   every command's own exit codes exist as values of that
#                     command's enumeration in its header; each command's help
#                     page (`hem-tool help <command>`, the registry rows) lists
#                     exactly its codes, and every registry command has an
#                     entry; the common codes appear where the tool
#                     defines and documents them (12 .. 16: the constants in
#                     startup.h / tool_auth.h; every common code: one row of
#                     the top help page's exit-codes block, 13 / 14 naming
#                     --mobile);
#   byte-values.json  every vector is a row of tests/unit/test_bytes_arg.c, which
#                     runs it through the BYTES parser (REQ-TOOL-040).
# Negative test: change one value in any JSON file; the gate must fail.
#
# implements: REQ-TOOL-030
# verifies: REQ-TOOL-030, REQ-TOOL-020 (rev 5: the per-command exit-code rows
#           equal the JSON; rev 7: the top page's common rows equal the
#           JSON's `common`), REQ-TOOL-031 / REQ-TOOL-032 (15 and 16 are the
#           tool's constants and are documented), REQ-TOOL-040 (the decoding
#           table is the conformance one)
#
#   cmake -DHEM_C_DIR=<c> -DHEM_CONFORMANCE_DIR=<repo>/conformance \
#         -DHEM_TOOL=<hem-tool binary> -P check_conformance_sync.cmake

cmake_minimum_required(VERSION 3.20)

foreach(_v HEM_C_DIR HEM_CONFORMANCE_DIR HEM_TOOL)
  if(NOT DEFINED ${_v})
    message(FATAL_ERROR "${_v} not set")
  endif()
endforeach()

set(_bad "")

# --- qr-payload.json ---------------------------------------------------------
file(READ "${HEM_CONFORMANCE_DIR}/qr-payload.json" _qr)
file(READ "${HEM_C_DIR}/tests/unit/test_ext_tool.c" _ext_test)
file(READ "${HEM_C_DIR}/sdk/tests/unit/test_notify.c" _sdk_test)
string(JSON _n LENGTH "${_qr}" vectors)
math(EXPR _last "${_n} - 1")
foreach(_i RANGE ${_last})
  string(JSON _name GET "${_qr}" vectors ${_i} name)
  string(JSON _hash GET "${_qr}" vectors ${_i} hash)
  string(FIND "${_ext_test}" "${_hash}" _p1)
  string(FIND "${_sdk_test}" "${_hash}" _p2)
  if(_p1 EQUAL -1 AND _p2 EQUAL -1)
    list(APPEND _bad "qr-payload.json/${_name}: hash ${_hash} is asserted by no test of this build")
  endif()
endforeach()
# The scripted request's payload is asserted verbatim by the tool test, as a
# C string literal split over several lines - so the check is field-wise: the
# `hash` field of vector 1's `expected`, in its C-literal form.
string(JSON _hash1 GET "${_qr}" vectors 1 hash)
string(FIND "${_ext_test}" "\\\"hash\\\":\\\"${_hash1}\\\"," _p3)
if(_p3 EQUAL -1)
  list(APPEND _bad "qr-payload.json/scripted-request-r.j.w: the hash field of `expected` is not asserted in test_ext_tool.c")
endif()
# Key order: the JSON `expected` strings put link, hash, user, email, hostname in that order.
foreach(_i RANGE ${_last})
  string(JSON _e GET "${_qr}" vectors ${_i} expected)
  if(NOT _e MATCHES "^\\{\"link\":.*\"hash\":.*\"user\":.*\"email\":.*\"hostname\":[^{]*\\}$")
    list(APPEND _bad "qr-payload.json vector ${_i}: `expected` does not keep the link, hash, user, email, hostname order")
  endif()
endforeach()

# --- exit-codes.json ---------------------------------------------------------
file(READ "${HEM_CONFORMANCE_DIR}/exit-codes.json" _ec)
# command -> the header whose enumeration carries its codes
set(_hdr_cert-install   cert_install.h)
set(_hdr_tls-recover    recover.h)
set(_hdr_recovery       recovery.h)
set(_hdr_selftest       selftest.h)
set(_hdr_ext_pair       ext_cmd.h)
set(_hdr_ext_login      ext_cmd.h)
set(_hdr_init-device    init_cmd.h)
set(_hdr_init-wizard    "init_cmd.h;wizard.h")
set(_hdr_keys_types     keytypes.h)
set(_hdr_logs_key       logs.h)
set(_hdr_hpke_open      hpke_cmd.h)
set(_hdr_otp_verify     otp_cmd.h)
set(_hdr_defrag_check   defrag_cmd.h)
set(_hdr_defrag_start   defrag_cmd.h)
set(_hdr_wipe-device    wipe.h)
set(_hdr_verify         verify_cmd.h)
set(_hdr_ecdh           ecdh_cmd.h)
set(_hdr_mac_verify     mac_cmd.h)
set(_hdr_cipher_decrypt cipher_cmd.h)
set(_hdr_cipher_unwrap  cipher_cmd.h)
string(JSON _ncmd LENGTH "${_ec}" commands)
math(EXPR _lastc "${_ncmd} - 1")
foreach(_i RANGE ${_lastc})
  string(JSON _cmd MEMBER "${_ec}" commands ${_i})
  string(REPLACE " " "_" _key "${_cmd}")
  if(NOT DEFINED _hdr_${_key})
    continue()                                   # commands with the common codes only
  endif()
  string(JSON _codes GET "${_ec}" commands "${_cmd}")
  string(JSON _ncodes LENGTH "${_codes}")
  if(_ncodes EQUAL 0)
    continue()
  endif()
  set(_text "")
  foreach(_h IN LISTS _hdr_${_key})
    file(READ "${HEM_C_DIR}/src/${_h}" _t)
    string(APPEND _text "${_t}")
  endforeach()
  list(JOIN _hdr_${_key} " + " _hdr_txt)
  math(EXPR _lastk "${_ncodes} - 1")
  foreach(_j RANGE ${_lastk})
    string(JSON _code MEMBER "${_codes}" ${_j})
    # an enumerator `= N,` or a `#define HEM_... N` (the wizard's and keytypes' codes)
    if(_code MATCHES "^[0-9]+$" AND
       NOT _text MATCHES "(=|#define[ \t]+HEM_[A-Z_]+)[ \t]*${_code}[ \t]*([,/\n]|$)")
      list(APPEND _bad "exit-codes.json/${_cmd}: code ${_code} is not a value of ${_hdr_txt}")
    endif()
  endforeach()
endforeach()
# The common codes the tool documents itself.
file(READ "${HEM_C_DIR}/src/startup.h" _startup)
file(READ "${HEM_C_DIR}/src/registry.c" _registry)
file(READ "${HEM_C_DIR}/src/tool_auth.h" _tool_auth)
if(NOT _startup MATCHES "HEM_TOOL_EXIT_INIT[ \t]+12")
  list(APPEND _bad "exit-codes.json/common: 12 is not HEM_TOOL_EXIT_INIT in startup.h")
endif()
if(NOT _tool_auth MATCHES "HEM_TOOL_EXIT_CONFIRM_TIMEOUT[ \t]*=[ \t]*13" OR
   NOT _tool_auth MATCHES "HEM_TOOL_EXIT_REJECTED[ \t]*=[ \t]*14")
  list(APPEND _bad "exit-codes.json/common: 13/14 are not the mobile codes of tool_auth.h")
endif()
if(NOT _tool_auth MATCHES "#define[ \t]+HEM_TOOL_EXIT_FIRMWARE[ \t]+15")
  list(APPEND _bad "exit-codes.json/common: 15 is not HEM_TOOL_EXIT_FIRMWARE in tool_auth.h")
endif()
if(NOT _tool_auth MATCHES "#define[ \t]+HEM_TOOL_EXIT_STATE[ \t]+16")
  list(APPEND _bad "exit-codes.json/common: 16 is not HEM_TOOL_EXIT_STATE in tool_auth.h")
endif()

# hem-tool's own help: the top page's exit-codes block has one row per common
# code (REQ-TOOL-020 rev 7), 13 and 14 naming --mobile; each command page
# lists exactly the command's own codes.
function(hem_help out_var)
  execute_process(COMMAND ${CMAKE_COMMAND} -E env --unset=EHEM_URL
                    --unset=EHEM_PASSPHRASE ${HEM_TOOL} help ${ARGN}
                  RESULT_VARIABLE _rc OUTPUT_VARIABLE _out ERROR_VARIABLE _err
                  TIMEOUT 30)
  if(NOT _rc EQUAL 0)
    set(_out "")
  endif()
  set(${out_var} "${_out}" PARENT_SCOPE)
endfunction()
hem_help(_top)
string(REGEX MATCH "\nexit codes \\(every command[^\n]*\n(  [0-9]+ [^\n]*\n)*" _top_block "${_top}")
if(_top_block STREQUAL "")
  list(APPEND _bad "exit-codes.json/common: the top help page has no exit-codes block")
endif()
string(REGEX MATCHALL "\n  [0-9]+ " _top_rows "${_top_block}")
set(_top_have "")
foreach(_r IN LISTS _top_rows)
  string(STRIP "${_r}" _r)
  list(APPEND _top_have "${_r}")
endforeach()
set(_top_want "")
string(JSON _ncommon LENGTH "${_ec}" common)
math(EXPR _lastcm "${_ncommon} - 1")
foreach(_j RANGE ${_lastcm})
  string(JSON _code MEMBER "${_ec}" common ${_j})
  if(_code MATCHES "^[0-9]+$")
    list(APPEND _top_want "${_code}")
  endif()
endforeach()
list(SORT _top_want COMPARE NATURAL)          # string(JSON MEMBER) sorts as text
if(NOT "${_top_have}" STREQUAL "${_top_want}")
  list(APPEND _bad "exit-codes.json/common: the top help page's exit-code rows are [${_top_have}], the JSON [${_top_want}]")
endif()
foreach(_code 13 14)
  if(NOT _top_block MATCHES "\n  ${_code} +--mobile: ")
    list(APPEND _bad "exit-codes.json/common: the top help page's row ${_code} does not name --mobile")
  endif()
endforeach()

foreach(_i RANGE ${_lastc})
  string(JSON _cmd MEMBER "${_ec}" commands ${_i})
  string(REPLACE " " ";" _words "${_cmd}")
  hem_help(_page ${_words})
  if(_page STREQUAL "")
    list(APPEND _bad "exit-codes.json/${_cmd}: `hem-tool help ${_cmd}` fails - no such command in the registry")
    continue()
  endif()
  # the rows between "exit codes:" and the "common:" line
  string(REGEX MATCH "\nexit codes:\n(  [0-9]+ [^\n]*\n)*  common:" _rows "${_page}")
  if(_rows STREQUAL "")
    list(APPEND _bad "exit-codes.json/${_cmd}: the help page has no exit-codes section")
    continue()
  endif()
  string(REGEX MATCHALL "\n  [0-9]+ " _page_codes "${_rows}")
  set(_have "")
  foreach(_pc IN LISTS _page_codes)
    string(STRIP "${_pc}" _pc)
    list(APPEND _have "${_pc}")
  endforeach()
  set(_want "")
  string(JSON _codes GET "${_ec}" commands "${_cmd}")
  string(JSON _ncodes LENGTH "${_codes}")
  if(_ncodes GREATER 0)
    math(EXPR _lastk "${_ncodes} - 1")
    foreach(_j RANGE ${_lastk})
      string(JSON _code MEMBER "${_codes}" ${_j})
      if(_code MATCHES "^[0-9]+$")
        list(APPEND _want "${_code}")
      endif()
    endforeach()
  endif()
  if(NOT "${_have}" STREQUAL "${_want}")
    list(APPEND _bad "exit-codes.json/${_cmd}: the help page lists codes [${_have}], the JSON [${_want}]")
  endif()
endforeach()

# Every registry command has an entry: the command table's rows in registry.c
# (`{ NULL, "status",` / `{ "keys", "list",`).
string(REGEX MATCHALL "\n    [{] (NULL|\"[a-z]+\"), \"[a-z][a-z-]*\"," _rows "${_registry}")
set(_nreg 0)
foreach(_r IN LISTS _rows)
  string(REGEX MATCH "[{] (NULL|\"[a-z]+\"), \"([a-z][a-z-]*)\"," _m "${_r}")
  set(_fam "${CMAKE_MATCH_1}")
  set(_name "${CMAKE_MATCH_2}")
  if(NOT _fam STREQUAL "NULL")
    string(REPLACE "\"" "" _fam "${_fam}")
    set(_name "${_fam} ${_name}")
  endif()
  math(EXPR _nreg "${_nreg} + 1")
  string(JSON _probe ERROR_VARIABLE _jerr GET "${_ec}" commands "${_name}")
  if(_jerr)
    list(APPEND _bad "exit-codes.json: the registry command '${_name}' has no entry")
  endif()
endforeach()
if(_nreg LESS 19)
  list(APPEND _bad "registry.c: only ${_nreg} command rows found - the table format changed?")
endif()

# --- byte-values.json ---------------------------------------------------------
file(READ "${HEM_CONFORMANCE_DIR}/byte-values.json" _bv)
file(READ "${HEM_C_DIR}/tests/unit/test_bytes_arg.c" _bv_test)
string(JSON _nbv LENGTH "${_bv}" vectors)
math(EXPR _lastbv "${_nbv} - 1")
foreach(_i RANGE ${_lastbv})
  string(JSON _value GET "${_bv}" vectors ${_i} value)
  string(JSON _expect GET "${_bv}" vectors ${_i} expect)
  string(JSON _file ERROR_VARIABLE _ferr GET "${_bv}" vectors ${_i} file)
  if(_ferr)
    set(_file "")
  endif()
  set(_row "{ \"${_value}\", \"${_file}\", \"${_expect}\" }")
  string(FIND "${_bv_test}" "${_row}" _p)
  if(_p EQUAL -1)
    list(APPEND _bad "byte-values.json vector ${_i}: the row ${_row} is not in test_bytes_arg.c")
  endif()
endforeach()

if(_bad)
  list(JOIN _bad "\n  " _bad_txt)
  message(FATAL_ERROR "the C implementation and conformance/ disagree (REQ-TOOL-030):\n  ${_bad_txt}")
endif()
message(STATUS "conformance in sync: ${_n} QR vectors, ${_ncmd} commands' exit codes (${_nreg} registry commands), ${_nbv} byte-value vectors")
