# check_tool_startup.cmake — hem-tool's start of run, on the REAL main.c.
#
# verifies: REQ-TOOL-024 (under a forced REQ-API-010 refusal `status` prints
#           ONE message and exits 12 before any other output or traffic;
#           help, --help, per-command help, --version and `keys types` still
#           work; usage errors keep exit 2; without the refusal the command
#           runs),
#           REQ-TOOL-025 (`--version` / `version` print the three-line
#           report, exit 0; the flag wins over a command),
#           REQ-TOOL-027 (`keys types [TYPE]` offline: no URL, no passphrase,
#           under the forced refusal; unknown TYPE exit 2),
#           REQ-TOOL-028 (`init-wizard` refuses init-device's flags with exit
#           2 and cancels on the end of input with exit 6, zero traffic),
#           REQ-TOOL-020 (rev 6: `--passphrase` was removed in 2.0.0 - in
#           either spelling, on any command, before --help: exit 2 with one
#           `error:` line naming EHEM_PASSPHRASE, the prompt and --mobile,
#           the value never echoed, before the SDK init; rev 7: the top page
#           lists every common exit code 0 / 1 / 2 / 12 .. 16 one row each,
#           each command page its own),
#           REQ-TOOL-068 rev 2 (a device URL without the https:// / http://
#           scheme, with a misspelt or another scheme or without a host,
#           from --url or EHEM_URL -> exit 2 naming the source and the fix
#           (the host kept, none guessed), then the commands that take
#           http:// - nothing sent; HTTP:// / HTTPS:// lowered and accepted),
#           REQ-TOOL-039 (on the real binary: `keys types --wait` → exit 2
#           naming the option and the command, before any SDK call;
#           `keys types --url x` → 0; `random 16 --kid K` → exit 2 with the
#           "removed in hem-tool 2.0" pointer, nothing sent),
#           REQ-TOOL-021 (rev 6: --master-words and --master-secret-hex were
#           removed in 2.0.0 - exit 2 naming the environment variable and
#           --master-file, the secret never echoed, nothing sent),
#           REQ-TOOL-039 rev 2 (the three removed flags are refused while
#           parsing, before --help / --version act),
#           REQ-TOOL-067 (no EHEM_PASSPHRASE and no terminal: exit 2
#           "no terminal to ask on" with nothing sent; Linux, via setsid),
#           REQ-TOOL-028 rev 8 (init-wizard --passphrase / --master-words -> the removal line),
#           REQ-TOOL-028 (rev 7: init-wizard refuses --policy and
#           --master-file pointing at init-device),
#           REQ-TOOL-041..047 / 039 / 040 (on the real binary: `kdf K --aead
#           x` -> 2 naming the option; `hpke seal K --info app` -> 2 naming
#           text:app; an http:// URL -> 2 - nothing sent in any of them),
#           REQ-TOOL-049 (`otp verify KID 123456` -> 2: the code is read from
#           stdin or --in, never from the command line, and not echoed),
#           REQ-TOOL-008 / 009 / 010 / 011 / 006 / 016 (the key commands,
#           random, sign and ext list over http:// -> 2 "refused over
#           http://"; random 0, a bad --mode, keys rm without a selection,
#           logs get 1234, a bad --challenge or --scope, an unknown --policy
#           -> 2 with no connection attempt: REQ-TOOL-033 "Order"),
#           REQ-TOOL-048 / 051 / 054 / 039 (otp over http:// -> 2; --counter
#           with --time -> 2; `defrag check --yes` -> 2 naming the option;
#           `config extra` -> 2; `otp` alone -> 2; help otp derive renders),
#           REQ-TOOL-055 .. 058 (verify / ecdh / mac gen / mac verify over
#           http:// -> 2 "refused over http://"; an empty message, a bad
#           --hash, --len without --hkdf, --hash without a peer, a missing
#           --mac -> 2 with no connection attempt; an unprefixed --sig
#           names the three forms sign prints; `mac` alone -> 2),
#           REQ-TOOL-059 .. 066 (cipher encrypt / decrypt / wrap / unwrap,
#           keys import and attest token KID over http:// -> 2 "refused over
#           http://"; attest show over http:// is not refused by the URL;
#           --aad with CBC, decrypt --iv without --ct, a 15-byte wrap input,
#           keys import --mode HPKE, attest token without --aud -> 2 with no
#           connection attempt; `cipher` / `attest` alone -> 2 naming the
#           subcommands; help cipher / help attest render)
#
# Run as a CTest (label `unit`):
#   cmake -DEHEM_TOOL=<hem-tool-forced-mismatch> -DEHEM_VERSION=<x.y.z> \
#         -P check_tool_startup.cmake
#
# The tool under test is main.c linked with tool_force_mismatch.c, whose
# constructor reads EHEM_TEST_FORCE_MISMATCH (version | probe). The device
# URL points at a closed local port: a run that got as far as a context would
# fail with exit 1 (unreachable), so exit 12 proves the refusal came first.

cmake_minimum_required(VERSION 3.20)

if(NOT DEFINED EHEM_TOOL OR NOT EXISTS "${EHEM_TOOL}")
  message(FATAL_ERROR "EHEM_TOOL not set or missing: ${EHEM_TOOL}")
endif()
if(NOT DEFINED EHEM_VERSION)
  message(FATAL_ERROR "EHEM_VERSION not set")
endif()

set(_url "http://127.0.0.1:1")

# run(<force> <args...>) → _rc, _out, _err in the caller's scope. The device
# environment is cleared so a sourced hem.env cannot leak in; stdin is an
# empty file (an interactive command sees the end of input at once).
set(_empty_input "${CMAKE_CURRENT_BINARY_DIR}/tool_startup_empty_input.txt")
file(WRITE "${_empty_input}" "")
function(run force)
  execute_process(
    COMMAND ${CMAKE_COMMAND} -E env
      --unset=EHEM_URL --unset=EHEM_PASSPHRASE --unset=EHEM_MASTER_WORDS
      --unset=EHEM_MASTER_SECRET_HEX
      EHEM_TEST_FORCE_MISMATCH=${force}
      ${EHEM_TOOL} ${ARGN}
    INPUT_FILE "${_empty_input}"
    RESULT_VARIABLE rc OUTPUT_VARIABLE out ERROR_VARIABLE err
    TIMEOUT 60)
  set(_rc "${rc}" PARENT_SCOPE)
  set(_out "${out}" PARENT_SCOPE)
  set(_err "${err}" PARENT_SCOPE)
  set(_what "[force=${force}] hem-tool ${ARGN}" PARENT_SCOPE)
endfunction()

# run_pw(<force> <args...>): as run(), with EHEM_PASSPHRASE=pw (the only
# passphrase source besides the prompt since 2.0.0, REQ-TOOL-020 rev 6).
function(run_pw force)
  execute_process(
    COMMAND ${CMAKE_COMMAND} -E env
      --unset=EHEM_URL --unset=EHEM_MASTER_WORDS --unset=EHEM_MASTER_SECRET_HEX
      EHEM_PASSPHRASE=pw
      EHEM_TEST_FORCE_MISMATCH=${force}
      ${EHEM_TOOL} ${ARGN}
    INPUT_FILE "${_empty_input}"
    RESULT_VARIABLE rc OUTPUT_VARIABLE out ERROR_VARIABLE err
    TIMEOUT 60)
  set(_rc "${rc}" PARENT_SCOPE)
  set(_out "${out}" PARENT_SCOPE)
  set(_err "${err}" PARENT_SCOPE)
  set(_what "[force=${force}, EHEM_PASSPHRASE set] hem-tool ${ARGN}" PARENT_SCOPE)
endfunction()

macro(expect_rc want)
  if(NOT "${_rc}" STREQUAL "${want}")
    message(FATAL_ERROR "${_what}: exit ${_rc}, expected ${want}\n"
                        "stdout:\n${_out}\nstderr:\n${_err}")
  endif()
endmacro()

macro(expect_in var text)
  string(FIND "${${var}}" "${text}" _pos)
  if(_pos EQUAL -1)
    message(FATAL_ERROR "${_what}: '${text}' not in ${var}:\n${${var}}")
  endif()
endmacro()

macro(expect_not_in var text)
  string(FIND "${${var}}" "${text}" _pos)
  if(NOT _pos EQUAL -1)
    message(FATAL_ERROR "${_what}: '${text}' unexpectedly in ${var}:\n${${var}}")
  endif()
endmacro()

macro(expect_empty var)
  if(NOT "${${var}}" STREQUAL "")
    message(FATAL_ERROR "${_what}: ${var} not empty:\n${${var}}")
  endif()
endmacro()

# The --version report: exactly four lines — `hem-tool <tool version>` first,
# `sdk:       encedo-hem <SDK version>` second (REQ-TOOL-025 rev 6).
macro(expect_version_report)
  expect_rc(0)
  expect_empty(_err)
  string(REGEX MATCHALL "\n" _nl "${_out}")
  list(LENGTH _nl _lines)
  if(NOT _lines EQUAL 4)
    message(FATAL_ERROR "${_what}: ${_lines} lines, expected 4:\n${_out}")
  endif()
  string(FIND "${_out}" "hem-tool ${HEM_TOOL_VERSION}\nsdk:       encedo-hem ${EHEM_VERSION}\n" _pos)
  if(NOT _pos EQUAL 0)
    message(FATAL_ERROR "${_what}: the first two lines are not 'hem-tool ${HEM_TOOL_VERSION}' / 'sdk:       encedo-hem ${EHEM_VERSION}':\n${_out}")
  endif()
  expect_in(_out "\ncrypto:    ")
  expect_in(_out " (compiled) / ")
  expect_in(_out "\ntransport: libcurl ")
endmacro()

# --- the refusal: one message, exit 12, nothing before it ------------------
# No --url and no EHEM_URL: if anything ran before the init, the default-URL
# notice would be on stderr.
run(version status)
expect_rc(12)
expect_empty(_out)
expect_not_in(_err "notice:")
string(REGEX MATCHALL "error:" _errors "${_err}")
list(LENGTH _errors _n)
if(NOT _n EQUAL 1)
  message(FATAL_ERROR "${_what}: ${_n} error lines, expected ONE message:\n${_err}")
endif()
expect_in(_err "EHEM_ERR_BACKEND_MISMATCH")
expect_in(_err "built against")
expect_in(_err "loaded")
expect_in(_err "remedy:")

run(probe --url ${_url} status)
expect_rc(12)
expect_empty(_out)
expect_in(_err "same version, incompatible build")

run(version --url ${_url} keys list)
expect_rc(12)
expect_in(_err "EHEM_ERR_BACKEND_MISMATCH")

# --- what works without the SDK: help and the version report ---------------
run(version help)
expect_rc(0)
expect_empty(_err)
expect_in(_out "usage: hem-tool")
expect_in(_out "--version")
expect_in(_out "\nexit codes (every command; its own codes: hem-tool help <command>):\n")
foreach(_code 0 1 2 12 13 14 15 16)
  expect_in(_out "\n  ${_code} ")          # REQ-TOOL-020 rev 7: one row each
endforeach()

run(version --help)
expect_rc(0)
expect_in(_out "usage: hem-tool")

run(version status --help)
expect_rc(0)
expect_in(_out "hem-tool status")

run(version help keys rm)
expect_rc(0)
expect_in(_out "--label-prefix")

run(version --version)
expect_version_report()
set(_report "${_out}")

run(version version)
expect_version_report()
if(NOT "${_out}" STREQUAL "${_report}")
  message(FATAL_ERROR "`version` and `--version` differ:\n${_out}\n---\n${_report}")
endif()

run(version --version status)          # the flag wins over a command
expect_version_report()

run(version status --version)
expect_version_report()

# `keys types` is local documentation: no URL, no passphrase (the env is
# cleared), any crypto library.
run(version keys types)
expect_rc(0)
expect_empty(_err)
expect_in(_out "SECP256R1")
expect_in(_out "MLDSA87")
expect_not_in(_out "notice:")

run(probe keys types ED25519)
expect_rc(0)
expect_in(_out "ED25519 - ")
expect_not_in(_out "ED448")

run(version keys types NOPE)
expect_rc(2)
expect_empty(_out)
expect_in(_err "'NOPE'")
expect_not_in(_err "EHEM_ERR_BACKEND_MISMATCH")

run(version keys types ED25519 extra)  # one TYPE at most
expect_rc(2)

# The flags removed in 2.0.0 (REQ-TOOL-020 rev 6, REQ-TOOL-021 rev 6,
# REQ-TOOL-039 rev 2): exit 2 while parsing - before the SDK init (the forced
# refusal would be 12), before --help / --version act - with ONE error line
# naming the replacement; the value is never echoed.
set(_pw_line "error: --passphrase was removed in hem-tool 2.0.0 - set EHEM_PASSPHRASE or let hem-tool ask (hidden prompt), or use --mobile")
foreach(_args
    "--passphrase;s3cr3tPW;keys;types"
    "--passphrase=s3cr3tPW;keys;types"
    "keys;list;--passphrase;s3cr3tPW;--help"
    "--passphrase;s3cr3tPW;--version"
    "init-wizard;--passphrase;s3cr3tPW"
    # eaten as another option's value: still refused, never echoed
    "--url;--passphrase;s3cr3tPW;status"
    "keys;gen;SECP256R1;--label;--passphrase;s3cr3tPW")
  run(version ${_args})
  expect_rc(2)
  expect_empty(_out)
  expect_in(_err "${_pw_line}")
  expect_not_in(_err "s3cr3tPW")
  expect_not_in(_err "EHEM_ERR_BACKEND_MISMATCH")
  string(REGEX MATCHALL "error:" _errs "${_err}")
  list(LENGTH _errs _nerr)
  if(NOT _nerr EQUAL 1)
    message(FATAL_ERROR "${_what}: ${_nerr} error lines, expected one:\n${_err}")
  endif()
endforeach()

run(version --url ${_url} init-device --user u --email e --hostname h
    --master-words "abandon zoo")
expect_rc(2)
expect_empty(_out)
expect_in(_err "error: --master-words was removed in hem-tool 2.0.0 - set EHEM_MASTER_WORDS or use --master-file FILE")
expect_not_in(_err "abandon")
run(version --url ${_url} init-device --user u --email e --hostname h
    --master-words=abandon)
expect_rc(2)
expect_in(_err "error: --master-words was removed")
expect_not_in(_err "abandon")
run(version --url ${_url} init-device --user u --email e --hostname h
    --master-secret-hex=00ff)
expect_rc(2)
expect_in(_err "error: --master-secret-hex was removed in hem-tool 2.0.0 - set EHEM_MASTER_SECRET_HEX or use --master-file FILE")
expect_not_in(_err "00ff")
run(version --url ${_url} init-device --user u --email e --hostname h
    --master-secret-hex 00ff)
expect_rc(2)
expect_not_in(_err "00ff")
# eaten as --user's value (REQ-TOOL-028 rev 8 "in any position")
run(version --url ${_url} init-device --hostname h --email e --user
    --master-words "abandon zoo")
expect_rc(2)
expect_empty(_out)
expect_in(_err "error: --master-words was removed in hem-tool 2.0.0")
expect_not_in(_err "abandon")
run(version --url ${_url} init-device --hostname h --email e --user
    --master-secret-hex 00ff)
expect_rc(2)
expect_in(_err "error: --master-secret-hex was removed")
expect_not_in(_err "00ff")
run(version init-wizard --master-words "abandon zoo")
expect_rc(2)
expect_empty(_out)
expect_in(_err "error: --master-words was removed in hem-tool 2.0.0")
expect_not_in(_err "abandon")
run(version --url ${_url} init-device --user u --email e --hostname h
    --master-file /nonexistent)
expect_rc(12)                         # a source of 2.0: parsed, then the init
expect_not_in(_err "removed")
expect_not_in(_err "warning:")

# REQ-TOOL-067: no EHEM_PASSPHRASE and no terminal to ask on (setsid: a new
# session without a controlling terminal) - exit 2 with the message, before
# the firmware check or any request (an https URL on a closed port: a request
# would fail with "connect").
if(CMAKE_HOST_UNIX AND NOT CMAKE_HOST_APPLE)
  find_program(_setsid setsid)
  if(_setsid)
    execute_process(
      COMMAND ${CMAKE_COMMAND} -E env
        --unset=EHEM_URL --unset=EHEM_PASSPHRASE
        EHEM_TEST_FORCE_MISMATCH=none
        ${_setsid} -w ${EHEM_TOOL} --url https://127.0.0.1:1 keys list
      INPUT_FILE "${_empty_input}"
      RESULT_VARIABLE _rc OUTPUT_VARIABLE _out ERROR_VARIABLE _err
      TIMEOUT 60)
    set(_what "setsid hem-tool keys list (no terminal, no EHEM_PASSPHRASE)")
    expect_rc(2)
    expect_empty(_out)
    expect_in(_err "error: no passphrase - set EHEM_PASSPHRASE (no terminal to ask on), or use --mobile")
    expect_not_in(_err "connect")
    expect_not_in(_err "firmware")
  endif()
endif()

# --- usage errors stay exit 2 (reported before the init) -------------------
run(version version extra)
expect_rc(2)

run(version)
expect_rc(2)

run(version --mobile cert-install)    # passphrase-only command: auth class
expect_rc(2)
expect_not_in(_err "EHEM_ERR_BACKEND_MISMATCH")

# REQ-TOOL-039: an option the command does not take - exit 2, one line, before
# the SDK init (no backend message) and before any request.
run(version keys types --wait)
expect_rc(2)
expect_empty(_out)
expect_in(_err "error: --wait is not an option of 'keys types' - see hem-tool help keys types")
expect_not_in(_err "EHEM_ERR_BACKEND_MISMATCH")

run(version keys types --url x)       # a shared option: accepted everywhere
expect_rc(0)
expect_in(_out "SECP256R1")

run(none --url ${_url} random 16 --kid 00000000000000000000000000000000)
expect_rc(2)
expect_in(_err "removed in hem-tool 2.0: the device random needs no key")
expect_not_in(_err "system")          # no request was attempted

run(none --url ${_url} kdf 00000000000000000000000000000000 --aead x)
expect_rc(2)
expect_empty(_out)
expect_in(_err "error: --aead is not an option of 'kdf' - see hem-tool help kdf")

run(none --url https://127.0.0.1:1 hpke seal 00000000000000000000000000000000 --info app)
expect_rc(2)
expect_empty(_out)
expect_in(_err "use text:app for a literal")
expect_not_in(_err "connect")         # refused before any request

run(none --url ${_url} xwing encaps 00000000000000000000000000000000 --x25519-kid 11111111111111111111111111111111)
expect_rc(2)
expect_in(_err "refused over http://")

# REQ-TOOL-008 / 009 / 010 / 011 / 006 / 016 / 033 on the real binary: the
# key commands (keymgmt / crypto, TLS-only in the device library) refuse an
# http:// URL first - exit 2, before the firmware check, a login or a push.
foreach(_args
    "keys;gen;ED25519;--label;x"
    "keys;rm;--all;--yes"
    "keys;update;00000000000000000000000000000000;--label;x"
    "keys;list"
    "keys;pub;00000000000000000000000000000000"
    "random;16"
    "sign;00000000000000000000000000000000"
    "verify;00000000000000000000000000000000;--sig;b64:AA=="
    "ecdh;00000000000000000000000000000000;--peer-kid;11111111111111111111111111111111"
    "mac;gen;00000000000000000000000000000000"
    "mac;verify;00000000000000000000000000000000;--mac;b64:AA=="
    "cipher;encrypt;00000000000000000000000000000000;--alg;AES256-GCM"
    "cipher;decrypt;00000000000000000000000000000000"
    "cipher;wrap;00000000000000000000000000000000"
    "cipher;unwrap;00000000000000000000000000000000"
    "keys;import;ED25519;--label;x"
    "attest;token;00000000000000000000000000000000;--aud;v"
    "ext;list")
  run_pw(none --url ${_url} ${_args})
  expect_rc(2)
  expect_empty(_out)
  expect_in(_err "refused over http://")
endforeach()

# REQ-TOOL-033 "Order" / REQ-TOOL-037: local refusals of the older commands
# exit 2 with nothing sent (an https URL on a closed port: any request would
# end in a connection failure, exit 1).
foreach(_args
    "random;0"
    "keys;gen;ED25519;--label;x;--mode;HPKE,ECDH"
    "keys;rm"
    "keys;update;00000000000000000000000000000000"
    "logs;get;1234"
    "logs;key;--challenge;zz"
    "ext;login;--scope;bogus"
    "init-device;--user;u;--email;e;--hostname;h;--master-generate;--policy;foo"
    "verify;00000000000000000000000000000000;--sig;b64:AA=="
    "ecdh;00000000000000000000000000000000;--peer-kid;11111111111111111111111111111111;--hash;sha256"
    "ecdh;00000000000000000000000000000000;--peer-kid;11111111111111111111111111111111;--len;32"
    "mac;gen;00000000000000000000000000000000;--hash;SHA2-256"
    "mac;verify;00000000000000000000000000000000"
    "cipher;encrypt;00000000000000000000000000000000;--alg;AES256-CBC;--aad;text:a"
    "cipher;decrypt;00000000000000000000000000000000;--iv;hex:00"
    "keys;import;ED25519;--label;x;--mode;HPKE"
    "attest;token"
    "attest;show;--nonce;hex:00")
  run_pw(none --url https://127.0.0.1:1 ${_args})
  expect_rc(2)
  expect_empty(_out)
  expect_not_in(_err "connect")
endforeach()

# REQ-TOOL-048..054 on the real binary: the OTP code is never an argument;
# otp is HTTPS only; defrag check takes no --yes; config takes no argument -
# every one exit 2 with nothing sent.
run(none --url https://127.0.0.1:1 otp verify 00000000000000000000000000000000 123456)
expect_rc(2)
expect_empty(_out)
expect_in(_err "reads the code from stdin or --in FILE, never from the command line")
expect_not_in(_err "123456")
expect_not_in(_err "connect")

run(none --url ${_url} otp code 00000000000000000000000000000000 --counter 0)
expect_rc(2)
expect_in(_err "refused over http://")

run(none --url https://127.0.0.1:1 otp code 00000000000000000000000000000000 --counter 1 --time 5)
expect_rc(2)
expect_in(_err "does not combine")
expect_not_in(_err "connect")

run(none --url ${_url} defrag check --yes)
expect_rc(2)
expect_in(_err "error: --yes is not an option of 'defrag check' - see hem-tool help defrag check")

run(none --url ${_url} config extra)
expect_rc(2)
expect_in(_err "unexpected argument 'extra'")

run(none --url ${_url} otp)
expect_rc(2)
expect_in(_err "'otp' needs a subcommand (code, verify, derive)")

run(none --url ${_url} mac)
expect_rc(2)
expect_in(_err "'mac' needs a subcommand (gen, verify)")

run(none --url ${_url} cipher)
expect_rc(2)
expect_in(_err "'cipher' needs a subcommand (encrypt, decrypt, wrap, unwrap)")

run(none --url ${_url} attest)
expect_rc(2)
expect_in(_err "'attest' needs a subcommand (show, token)")

# a 15-byte wrap input: 2 before any connection (stdin from a file)
set(_wrap15 "${CMAKE_CURRENT_BINARY_DIR}/tool_startup_wrap15.bin")
file(WRITE "${_wrap15}" "123456789012345")
run_pw(none --url https://127.0.0.1:1 cipher wrap 00000000000000000000000000000000 --in ${_wrap15})
expect_rc(2)
expect_empty(_out)
expect_in(_err "16..2048")
expect_not_in(_err "connect")

# attest show runs over http:// (no key involved): the URL is not refused -
# the closed port is what fails.
run_pw(none --url ${_url} attest show)
expect_rc(1)
expect_not_in(_err "refused over http://")

run(version help cipher)
expect_rc(0)
expect_in(_out "cipher encrypt")
expect_in(_out "cipher unwrap")
run(version help attest token)
expect_rc(0)
expect_in(_out "UNVERIFIED")

run_pw(none --url https://127.0.0.1:1 verify 00000000000000000000000000000000 --sig sig.txt)
expect_rc(2)
expect_empty(_out)
expect_in(_err "--sig b64:\"$(cat FILE)\"")
expect_not_in(_err "connect")

run(version help otp derive)
expect_rc(0)
expect_in(_out "encedo-derive:v1:sha1")

run(none --url ${_url} status --label x)
expect_rc(2)
expect_in(_err "error: --label is not an option of 'status'")
expect_not_in(_err "system status")

run(version help init-device)         # REQ-TOOL-020 rev 5: its own exit codes
expect_rc(0)
expect_in(_out "exit codes:")
expect_in(_out "  3   the device is already initialised (409, confirmed by its status)")
expect_in(_out "15 firmware below 1.3.0, 16 device busy/state")

# --- no forced refusal: the init passes and the command runs ---------------
run(none --url ${_url} status)
expect_rc(1)                          # unreachable — the command DID run
expect_not_in(_err "EHEM_ERR_BACKEND_MISMATCH")
expect_in(_err "system status")

# init-wizard (REQ-TOOL-028): init-device's flags are refused (exit 2); the
# end of input at the first prompt cancels — exit 6, and nothing reached the
# device (a request to the closed port would have failed with exit 1).
run(none --url ${_url} init-wizard --user alice)
expect_rc(2)
expect_in(_err "init-device")

run(none --url ${_url} init-wizard --policy none)
expect_rc(2)
expect_in(_err "use init-device")
run(none --url ${_url} init-wizard --master-file f)
expect_rc(2)
expect_in(_err "use init-device")

run(none --url ${_url} init-wizard)
expect_rc(6)
expect_in(_out "cancelled - nothing was sent to the device")
expect_not_in(_err "EHEM_ERR_")

# REQ-TOOL-068: the device URL names its scheme. No scheme, another scheme or
# no host - from --url or from EHEM_URL - is exit 2 before any context is made
# (nothing sent: a request to a closed port would say "connect"), naming the
# source and the fix, then where http:// is allowed; the scheme in upper case
# is lowered and accepted (the run reaches the closed port: exit 1).
run(none --url prod.ence.do status)
expect_rc(2)
expect_empty(_out)
expect_in(_err "error: --url prod.ence.do has no scheme - https:// or http:// is required\n  give https://prod.ence.do\n")
expect_in(_err "http:// is for a device without its TLS certificate")
expect_in(_err "status, checkin, init-device, init-wizard")
expect_in(_err "the key and crypto commands need https://:")
expect_not_in(_err "connect")
expect_not_in(_err "EHEM_ERR_ARG")
run(none --url ftp://prod.ence.do keys list)
expect_rc(2)
expect_in(_err "error: --url ftp://prod.ence.do - only https:// or http:// is allowed\n  give https://prod.ence.do\n")
expect_not_in(_err "connect")
run(none --url https:// status)
expect_rc(2)
expect_in(_err "error: --url https:// names no host\n  give https://<host>\n")
run(none --url http:/prod.ence.do status)   # misspelt: the host kept
expect_rc(2)
expect_in(_err "error: --url http:/prod.ence.do has a misspelt scheme - https:// or http:// is required\n  give https://prod.ence.do\n")
expect_not_in(_err "connect")
function(run_env_url url)
  execute_process(
    COMMAND ${CMAKE_COMMAND} -E env
      --unset=EHEM_PASSPHRASE --unset=EHEM_MASTER_WORDS
      --unset=EHEM_MASTER_SECRET_HEX
      EHEM_URL=${url} EHEM_TEST_FORCE_MISMATCH=none
      ${EHEM_TOOL} ${ARGN}
    INPUT_FILE "${_empty_input}"
    RESULT_VARIABLE rc OUTPUT_VARIABLE out ERROR_VARIABLE err
    TIMEOUT 60)
  set(_rc "${rc}" PARENT_SCOPE)
  set(_out "${out}" PARENT_SCOPE)
  set(_err "${err}" PARENT_SCOPE)
  set(_what "[EHEM_URL=${url}] hem-tool ${ARGN}" PARENT_SCOPE)
endfunction()
run_env_url(prod.ence.do status)
expect_rc(2)
expect_in(_err "error: EHEM_URL prod.ence.do has no scheme - https:// or http:// is required\n  give https://prod.ence.do\n")
expect_not_in(_err "connect")
run_env_url(HTTP://127.0.0.1:1 keys list)  # lowered: the http:// refusal
expect_rc(2)
expect_in(_err "keys list needs the device's https:// URL")
run_env_url(HTTPS://127.0.0.1:1 status)    # lowered: reaches the closed port
expect_rc(1)
expect_in(_err "EHEM_ERR_UNREACHABLE")
expect_not_in(_err "scheme")
run(none --url ${_url} status)              # http:// passes the check
expect_rc(1)
expect_not_in(_err "scheme")

run(none --version)
expect_version_report()
if(NOT "${_out}" STREQUAL "${_report}")
  message(FATAL_ERROR "the version report changed under the forced refusal:\n"
                      "${_out}\n---\n${_report}")
endif()

message(STATUS "hem-tool startup: refusal, pre-init commands and version report OK")
