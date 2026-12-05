# check_arg_exit.cmake — the usage exit 2 is for local validation only
# (REQ-TOOL-037): with SDK 2.0 a device's HTTP 400 is EHEM_ERR_ARG too, so no
# tool source maps EHEM_ERR_ARG to a command's usage code directly. The one
# place that tells them apart is tool_auth.c (hem_tool_rc_is_local_arg /
# hem_tool_login_exit); every other source goes through it.
# Negative test: write `(rc == EHEM_ERR_ARG) ? HEM_X_USAGE : ...` into any
# src/*.c other than tool_auth.c; the gate must fail.
#
# verifies: REQ-TOOL-037
#
#   cmake -DHEM_SRC_DIR=<c>/src -P check_arg_exit.cmake
if(NOT DEFINED HEM_SRC_DIR)
  message(FATAL_ERROR "HEM_SRC_DIR is not set")
endif()
file(GLOB _srcs "${HEM_SRC_DIR}/*.c")
set(_bad "")
set(_n 0)
foreach(_f IN LISTS _srcs)
  get_filename_component(_name "${_f}" NAME)
  if(_name STREQUAL "tool_auth.c")
    continue()
  endif()
  math(EXPR _n "${_n} + 1")
  file(STRINGS "${_f}" _lines REGEX "EHEM_ERR_ARG.*_USAGE|_USAGE.*EHEM_ERR_ARG")
  foreach(_l IN LISTS _lines)
    string(STRIP "${_l}" _l)
    list(APPEND _bad "${_name}: ${_l}")
  endforeach()
endforeach()
if(_bad)
  list(JOIN _bad "\n  " _txt)
  message(FATAL_ERROR "EHEM_ERR_ARG mapped to a usage exit outside tool_auth.c (REQ-TOOL-037 - a device 400 is exit 1):\n  ${_txt}")
endif()
message(STATUS "usage exits from EHEM_ERR_ARG only through tool_auth.c: ${_n} sources")
