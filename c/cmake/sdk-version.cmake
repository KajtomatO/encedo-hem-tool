# The ONE declared pin of the Encedo HEM C SDK this implementation is built
# against, held as two values because an SDK release candidate builds as its
# final version (the SDK's project(VERSION), its CMake package version and
# ehem_version() all said 2.0.0 for the tag v2.0.0-rc1). The pin is the final
# v2.0.0 since 2026-12-13 (it was v2.0.0-rc1 before), so the two values are
# equal now; an -rc label is still accepted for a future SDK candidate:
# implements: REQ-PKG-001
#   HEM_TOOL_SDK_VERSION  the SDK's API / CMake version, X.Y.Z - what
#                         find_package(encedo-hem ... EXACT), the submodule's
#                         PROJECT_VERSION and the `sdk:` line of
#                         `hem-tool --version` must equal;
#   HEM_TOOL_SDK_TAG      the release label, X.Y.Z or X.Y.Z-rcN - the
#                         submodule's tag (git -C sdk checkout v<label>) and the
#                         package the release job downloads
#                         (encedo-hem-<label>-<os>-x86_64). It must start with
#                         HEM_TOOL_SDK_VERSION. A final hem-tool tag (c-vX.Y.Z)
#                         refuses an -rc label (scripts/release/package.sh).
# Bumping: edit both values, move the submodule to the matching tag, run the
# test suite, then the package-mode build (c/docs/RELEASING.md).
set(HEM_TOOL_SDK_VERSION 2.0.0)
set(HEM_TOOL_SDK_TAG 2.0.0)
