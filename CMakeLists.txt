# Copyright (c) 2018-2023 Ribose Inc.
# All rights reserved.
#
# Redistribution and use in source and binary forms, with or without
# modification, are permitted provided that the following conditions
# are met:
# 1. Redistributions of source code must retain the above copyright
#    notice, this list of conditions and the following disclaimer.
# 2. Redistributions in binary form must reproduce the above copyright
#    notice, this list of conditions and the following disclaimer in the
#    documentation and/or other materials provided with the distribution.
#
# THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
# ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED
# TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR
# PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDERS OR CONTRIBUTORS
# BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
# CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
# SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
# INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
# CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
# ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
# POSSIBILITY OF SUCH DAMAGE.

# 3.7+ for the BZip2 target in the cmake-bundled finder (basic build)
# 3.8+ for CPACK_RPM_MAIN_COMPONENT (RPM packaging)
# 3.10+ for CPackFreeBSD (FreeBSD packaging)
# 3.10+ for gtest_discover_tests (parallel rnp_tests)
# 3.12+ for NAMELINK_COMPONENT (for better RPM packaging)
# 3.12+ for Python3 find module
# 3.14+ for object library link dependency propagation
# 3.18+ for OpenSSL::applink
cmake_minimum_required(VERSION 3.18)

# contact email, other info
include(cmake/info.cmake)

# determine version
if (NOT EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/cmake/version.cmake")
  file(DOWNLOAD https://raw.githubusercontent.com/rnpgp/cmake-versioning/main/version.cmake
    "${CMAKE_CURRENT_SOURCE_DIR}/cmake/version.cmake")
endif()
include(cmake/version.cmake)
determine_version("${CMAKE_CURRENT_SOURCE_DIR}" RNP)

# project name, etc
project(RNP
  VERSION "${RNP_VERSION}"
  LANGUAGES C CXX
  DESCRIPTION "${PACKAGE_DESCRIPTION_SHORT}"
)

# Cross-compilation setup. When CMAKE_SYSTEM_NAME differs from CMAKE_HOST_SYSTEM_NAME,
# CMake sets CMAKE_CROSSCOMPILING=TRUE. We additionally expose RNP_CROSSCOMPILING so
# child modules (libsexpp) and find modules can branch without re-deriving it, and
# constrain find_package/find_path/find_library to CMAKE_FIND_ROOT_PATH (the target
# sysroot). Build-time helper executables (run during configure) bypass the root path
# via explicit NO_CMAKE_FIND_ROOT_PATH on the relevant find_program/find_package calls.
if(CMAKE_CROSSCOMPILING)
  set(RNP_CROSSCOMPILING TRUE)
  set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
  set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)
  set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)
  set(CMAKE_FIND_ROOT_PATH_MODE_PACKAGE ONLY)
endif()

# OHOS (OpenHarmony) is musl-based; the OHOS NDK's ohos.toolchain.cmake sets
# CMAKE_SYSTEM_NAME=OHOS. We set RNP_TARGET_OHOS so downstream code can branch on
# OHOS-specific quirks (musl rootfs layout, etc.).
if(CMAKE_SYSTEM_NAME STREQUAL "OHOS")
  set(RNP_TARGET_OHOS TRUE)
  add_compile_definitions(RNP_PLATFORM_OHOS=1)
endif()

# Some cross-compile toolchain files (e.g. ohos.toolchain.cmake) default
# CMAKE_INSTALL_PREFIX to /usr for sysroot staging. That causes install to
# write to /usr/lib on the host filesystem. Surface a NOTICE so packagers
# know to set DESTDIR or pass --prefix to cmake --install.
if((CMAKE_INSTALL_PREFIX STREQUAL "/usr" OR CMAKE_INSTALL_PREFIX STREQUAL "/usr/local")
    AND CMAKE_CROSSCOMPILING AND NOT DEFINED ENV{DESTDIR})
  message(NOTICE
    "CMAKE_INSTALL_PREFIX is '${CMAKE_INSTALL_PREFIX}' under cross-compile. "
    "Install will write to '${CMAKE_INSTALL_PREFIX}/${CMAKE_INSTALL_LIBDIR}' on the host. "
    "For sysroot staging, set DESTDIR or pass --prefix to cmake --install.")
endif()

# tri-state options
set(TRISTATE_VALUES On Off Auto)

# options
option(ENABLE_COVERAGE "Enable code coverage testing.")
option(ENABLE_SANITIZERS "Enable ASan and other sanitizers.")
option(ENABLE_TEST_STACKTRACE
       "Print a native stack trace when rnp_tests crashes (POSIX only)." OFF)

# Windows runtime DLL deployment: install linked DLLs (Botan/OpenSSL, bzip2,
# zlib, getopt, ...) next to the CLI binaries and copy them into the build
# output directory so the tools run without manually editing PATH.
set(RNP_INSTALL_RUNTIME_DEPS "")
if (WIN32 AND CMAKE_VERSION VERSION_GREATER_EQUAL 3.21)
  set(RNP_INSTALL_RUNTIME_DEPS
    RUNTIME_DEPENDENCIES
    PRE_EXCLUDE_REGEXES "^api-ms-.*" "^ext-ms-.*"
    POST_EXCLUDE_REGEXES ".*[Ww][Ii][Nn][Dd][Oo][Ww][Ss].*")
  set(rnp_vcpkg_bin_dirs "")
  if (VCPKG_INSTALLED_DIR AND VCPKG_TARGET_TRIPLET)
    foreach (vcpkg_bin
             "${VCPKG_INSTALLED_DIR}/${VCPKG_TARGET_TRIPLET}/bin"
             "${VCPKG_INSTALLED_DIR}/${VCPKG_TARGET_TRIPLET}/debug/bin")
      if (EXISTS "${vcpkg_bin}")
        list(APPEND rnp_vcpkg_bin_dirs "${vcpkg_bin}")
      endif()
    endforeach()
  endif()
  if (rnp_vcpkg_bin_dirs)
    list(APPEND RNP_INSTALL_RUNTIME_DEPS DIRECTORIES ${rnp_vcpkg_bin_dirs})
  endif()
  function(rnp_enable_windows_runtime_deps target)
    get_target_property(target_type ${target} TYPE)
    if (target_type STREQUAL "EXECUTABLE" OR
        target_type STREQUAL "SHARED_LIBRARY" OR
        target_type STREQUAL "MODULE_LIBRARY")
      add_custom_command(TARGET ${target} POST_BUILD
        COMMAND ${CMAKE_COMMAND}
                "-DRNP_RUNTIME_DLLS=$<JOIN:$<TARGET_RUNTIME_DLLS:${target}>,|>"
                "-DRNP_DEST=$<TARGET_FILE_DIR:${target}>"
                -P "${PROJECT_SOURCE_DIR}/cmake/copy_runtime_deps.cmake"
        VERBATIM)
    endif()
  endfunction()
else()
  function(rnp_enable_windows_runtime_deps target)
  endfunction()
endif()
option(ENABLE_FUZZERS "Enable fuzz targets.")
option(DOWNLOAD_GTEST "Download Googletest" On)
option(SYSTEM_LIBSEXPP "Use system sexpp library" OFF)
# The G10 key store (the GnuPG-style s-expression format, used for the
# private-keys-v1.d directory of a GnuPG home) is the only consumer of the sexpp
# library. Turning this off removes the G10 key store together with the sexpp
# dependency, so the libsexpp submodule is not needed at all, see issue #2252.
option(ENABLE_G10 "Enable the G10 (GnuPG-style s-expression) key store support." ON)
# TPM 2.0-backed secret keys (issue #2845). Off by default: enabling it needs
# the tpm2-tss ESAPI and TCTI loader development packages (tss2-esys, tss2-mu,
# tss2-tctildr). The TPM sources are compiled only when this is ON.
option(ENABLE_TPM "Enable TPM 2.0-backed secret keys (requires tpm2-tss)." OFF)
option(ENABLE_SOPV "Build the libsopv verification-only C API shared library." ON)
set(SOPV_SOVERSION 0)
# nlohmann/json is vendored as a single-header under src/lib/nlohmann/ — see
# JSON_VENDORED below. This option is kept for documentation only; if set to
# ON it would let a downstream consumer override the vendored copy via
# find_package(nlohmann_json), but the project itself always vendors.
set(JSON_VENDORED ON CACHE BOOL "Use vendored nlohmann/json (single-header under src/lib/nlohmann/)" FORCE)

# crypto components
function(tristate_feature_auto NAME DESCRIPTION)
  set(${NAME} Auto CACHE STRING ${DESCRIPTION})
  set_property(CACHE ${NAME} PROPERTY STRINGS ${TRISTATE_VALUES})
endfunction()
set(ENABLE_SM2 Auto CACHE STRING "Enable SM2/SM3/SM4 algorithms support.")
set_property(CACHE ENABLE_SM2 PROPERTY STRINGS ${TRISTATE_VALUES})
set(ENABLE_AEAD Auto CACHE STRING "Enable AEAD ciphers support.")
set_property(CACHE ENABLE_AEAD PROPERTY STRINGS ${TRISTATE_VALUES})
set(ENABLE_AEAD_GCM Auto CACHE STRING "Enable the GCM AEAD algorithm support.")
set_property(CACHE ENABLE_AEAD_GCM PROPERTY STRINGS ${TRISTATE_VALUES})
set(ENABLE_TWOFISH Auto CACHE STRING "Enable Twofish cipher support.")
set_property(CACHE ENABLE_TWOFISH PROPERTY STRINGS ${TRISTATE_VALUES})
set(ENABLE_BRAINPOOL Auto CACHE STRING "Enable Brainpool curves support.")
set_property(CACHE ENABLE_BRAINPOOL PROPERTY STRINGS ${TRISTATE_VALUES})
set(ENABLE_IDEA Auto CACHE STRING "Enable IDEA algorithm support.")
set_property(CACHE ENABLE_IDEA PROPERTY STRINGS ${TRISTATE_VALUES})
tristate_feature_auto(ENABLE_BLOWFISH "Enable Blowfish cipher support.")
tristate_feature_auto(ENABLE_CAST5 "Enable CAST5 cipher support.")
tristate_feature_auto(ENABLE_RIPEMD160 "Enable RIPEMD-160 hash support.")

# compression
tristate_feature_auto(ENABLE_BZIP2 "Enable BZip2 compression support.")

option(ENABLE_CRYPTO_REFRESH "Enable crypto-refresh (RFC 9580) support (v6)." ON)
tristate_feature_auto(ENABLE_PQC "Enable post-quantum cryptography (ML-KEM, ML-DSA, SLH-DSA composites).")

# Persistent symmetric keys (draft-ietf-openpgp-persistent-symmetric-keys):
# the Persistent Symmetric Key Packet (type 40, algorithm ID 0) and its
# grammar. The draft is still a working-group document, so this is off by
# default. It builds on the v6 key format, so it requires crypto-refresh.
option(ENABLE_PERSISTENT_SYMMETRIC_KEYS
  "Enable persistent symmetric keys (draft-ietf-openpgp-persistent-symmetric-keys)."
  OFF)
if(ENABLE_PERSISTENT_SYMMETRIC_KEYS AND NOT ENABLE_CRYPTO_REFRESH)
  message(FATAL_ERROR
    "ENABLE_PERSISTENT_SYMMETRIC_KEYS requires ENABLE_CRYPTO_REFRESH (v6 key format).")
endif()

# Note: The following flag is only temporary and will be removed once POC is in a stable state
option(ENABLE_PQC_DBG_LOG "Enable debug logging for PQC")

# FIPS-compliant mode foundation. See docs/security.adoc for the certification
# boundary and limitations. When enabled this forces the OpenSSL backend
# (OpenSSL 3.x is required for the FIPS provider) and defines the RNP_FIPS_MODE
# preprocessor macro, which tightens the default security profile.
option(ENABLE_FIPS_MODE "Build rnp with FIPS-compliant defaults (requires OpenSSL 3.x)")

option(ENABLE_BOUNDS_CHECKS
  "Check accesses to C++ standard library containers at run time." ON)

set(ENABLE_DOC Auto CACHE STRING "Enable building documentation.")
set_property(CACHE ENABLE_DOC PROPERTY STRINGS ${TRISTATE_VALUES})

# Issue #2347: stack size, in bytes, baked into the rnp_tests executable on
# Windows, where the limit cannot be applied from the shell as on POSIX
# (ulimit -s). It lets a Windows leg emulate a platform with a small default
# stack. Empty keeps the platform default.
set(RNP_TEST_STACK_SIZE "" CACHE STRING
  "Stack size in bytes for the rnp_tests executable on Windows (MSVC and MinGW only)."
)

# so we can use our bundled finders
list(PREPEND CMAKE_MODULE_PATH "${PROJECT_SOURCE_DIR}/cmake/Modules")

# crop the source path prefix in logged file names. GCC and Clang do this at
# preprocessing time via -fmacro-prefix-map, which stays correct even when the
# build system applies its own prefix mapping (Debian's reproducible builds do),
# where manual offset stripping of __FILE__ would corrupt the logged path.
# MSVC keeps the computed prefix length instead.
if (MSVC)
  string(LENGTH "${CMAKE_SOURCE_DIR}/" SOURCE_PATH_SIZE)
  add_definitions("-DSOURCE_PATH_SIZE=${SOURCE_PATH_SIZE}")
else()
  # map away from "<srcdir>/src" so logged paths keep their historical "/lib/..." shape
  add_compile_options("-fmacro-prefix-map=${CMAKE_SOURCE_DIR}/src=")
  add_definitions("-DSOURCE_PATH_SIZE=0")
endif()

# required modules
include(CTest)
include(FetchContent)

# default to a release build
if (NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release CACHE STRING
    "Build type. Options are: None Debug Release RelWithDebInfo MinSizeRel."
    FORCE
  )
endif()

# crypto backend
if (NOT CRYPTO_BACKEND)
  set(CRYPTO_BACKEND "botan" CACHE STRING
    "Crypto backend. Possible values are botan and openssl. Default is botan."
    FORCE
  )
endif()
string(TOLOWER ${CRYPTO_BACKEND} CRYPTO_BACKEND_LOWERCASE)
if(CRYPTO_BACKEND_LOWERCASE STREQUAL "botan")
  # Default value; version 2 or 3 of Botan
  set(CRYPTO_BACKEND_BOTAN 1)
elseif(CRYPTO_BACKEND_LOWERCASE STREQUAL "botan3")
  set(CRYPTO_BACKEND "botan")
  set(CRYPTO_BACKEND_LOWERCASE "botan")
  # Require version 3 of Botan
  set(CRYPTO_BACKEND_BOTAN 1)
  set(CRYPTO_BACKEND_BOTAN3 1)
elseif(CRYPTO_BACKEND_LOWERCASE STREQUAL "openssl")
  set(CRYPTO_BACKEND_OPENSSL 1)
else()
  message(FATAL_ERROR "Invalid crypto backend: ${CRYPTO_BACKEND}")
endif()

# FIPS mode requires the OpenSSL backend because only OpenSSL ships a validated
# FIPS provider module. Botan has no equivalent that rnp consumes today.
if(ENABLE_FIPS_MODE AND NOT CRYPTO_BACKEND_OPENSSL)
  message(FATAL_ERROR
    "ENABLE_FIPS_MODE requires the OpenSSL backend (CRYPTO_BACKEND=openssl), "
    "but CRYPTO_BACKEND='${CRYPTO_BACKEND}' was selected. "
    "FIPS mode relies on the OpenSSL 3.x FIPS provider; rerun CMake with "
    "-DCRYPTO_BACKEND=openssl -DENABLE_FIPS_MODE=On.")
endif()

# The crypto-refresh (RFC 9580) support is enabled by default, but it is not
# available with Botan 2.x, so gracefully turn it off rather than fail the
# configure. Done in the top-level scope, before subdirectories consume the
# option.
if(ENABLE_CRYPTO_REFRESH AND CRYPTO_BACKEND_BOTAN)
  find_package(Botan 3.6.0 QUIET)
  if(NOT Botan_FOUND)
    set(ENABLE_CRYPTO_REFRESH OFF)
    message(WARNING
      "The crypto-refresh (RFC 9580) support requires Botan 3.6.0 or newer. "
      "Building against the older Botan, so it is turned off.")
  endif()
endif()

if(MSVC)
  # This works both for MSVC and CL on Windows
  # Recent version of MSVC toolset issues c++17 deprecation warning even if we use /std:c++11
  add_compile_definitions(
    _CRT_SECURE_NO_WARNINGS
    _CRT_NONSTDC_NO_DEPRECATE
    _SILENCE_CXX17_C_HEADER_DEPRECATION_WARNING
  )
else(MSVC)
  # set warning flags at the top level
  add_compile_options(
    -Wall -Wextra
    -Wunreachable-code -Wpointer-arith
    -Wmissing-declarations
  )
# relax some warnings a bit
  add_compile_options(
    -Wno-pedantic
    -Wno-ignored-qualifiers
    -Wno-unused-parameter
    -Wno-missing-field-initializers
  )
endif(MSVC)

# Bounds checks of the C++ standard library which are meant for release builds:
# an out-of-range access to a std::vector or a std::string stops the program
# instead of reading or writing other memory. Each library ignores the macros of
# the others.
if(ENABLE_BOUNDS_CHECKS)
  add_compile_definitions(
    _GLIBCXX_ASSERTIONS
    _LIBCPP_HARDENING_MODE=_LIBCPP_HARDENING_MODE_FAST
    _MSVC_STL_HARDENING=1
  )
endif()

# set a few other things at the top level to prevent incompatibilities
set(CMAKE_C_STANDARD 99)
if(NOT CMAKE_CXX_STANDARD)
  set(CMAKE_CXX_STANDARD 11)
endif()
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
add_definitions(-D_GNU_SOURCE)

if((ENABLE_COVERAGE OR ENABLE_SANITIZERS) AND NOT GENERATOR_IS_MULTI_CONFIG)
  message("Forcing build type to Debug (for code coverage or sanitizers).")
  set(CMAKE_BUILD_TYPE Debug CACHE STRING "Build type. Forced to Debug." FORCE)
endif((ENABLE_COVERAGE OR ENABLE_SANITIZERS) AND NOT GENERATOR_IS_MULTI_CONFIG)

# coverage
if(ENABLE_COVERAGE)
  if(NOT CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
    message(FATAL_ERROR "Coverage has only been tested with the GNU compiler.")
  endif()
  add_compile_options(--coverage -O0)
  link_libraries(--coverage)
endif(ENABLE_COVERAGE)

# sanitizers
if(ENABLE_SANITIZERS)
  if(MSVC)
    add_compile_options(/fsanitize=address /Zi "$<$<CONFIG:Release>:/MT>" "$<$<CONFIG:Debug>:/MTd>")
    add_link_options(/INCREMENTAL:NO /DEBUG)
  elseif (CMAKE_CXX_COMPILER_ID MATCHES "Clang|GNU")
    set(SANITIZER_FLAGS -fsanitize=leak,address,undefined)
    if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU" AND CMAKE_CXX_COMPILER_VERSION VERSION_LESS 10)
      # GCC 8/9 reports the Googletest TestFactoryBase destructor as an
      # invalid vptr call (GCC PR 94325).
      list(APPEND SANITIZER_FLAGS -fno-sanitize=vptr)
    endif()
    add_compile_options(${SANITIZER_FLAGS} -fno-sanitize-recover=undefined -fno-omit-frame-pointer -fno-common -O1)
    link_libraries(${SANITIZER_FLAGS})
  else()
    message(FATAL_ERROR "Sanitizers have only been tested with the Clang, GNU, or Microsoft Visual Studio compilers.")
  endif()
endif(ENABLE_SANITIZERS)

# adoc for man generation
if (ENABLE_DOC)
  include(AdocMan)
endif()

# make sure that msvc set full path in __FILE__ macro
if(MSVC)
  add_compile_options(/FC)
endif()

# everything else is in subdirs
add_subdirectory(src/examples)
if (ENABLE_FUZZERS)
  add_subdirectory(src/fuzzing)
  add_compile_options(-DFUZZERS_ENABLED=1)
endif()
add_subdirectory(src/common)

if (NOT ENABLE_G10)
# The G10 key store is the only sexpp consumer, so a build without it needs
# neither the bundled submodule nor a system-installed library, see issue #2252.
  if (SYSTEM_LIBSEXPP)
    message(STATUS "SYSTEM_LIBSEXPP is ignored since ENABLE_G10 is Off")
  endif ()
  set(SYSTEM_LIBSEXPP OFF)
  set(SEXPP_TARGET "")
  set(SEXPP_INCLUDE_DIRS "")
  message(STATUS "G10 key store support is disabled (ENABLE_G10=Off)")
elseif (SYSTEM_LIBSEXPP)
  # sexpp exports the sexpp::sexpp target via its CMake package config since
  # v0.9.1; fall back to pkg-config for older installations.
  find_package(sexpp 0.8.7 QUIET)
  if (NOT TARGET sexpp::sexpp)
    find_package(PkgConfig QUIET)
    pkg_check_modules(SEXPP sexpp>=0.8.7 REQUIRED)
    find_library(SEXPP_LIBRARY
      NAMES
        "libsexpp"
        "sexpp"
      HINTS
        "${SEXPP_LIBRARY_DIRS}"
    )
    add_library(sexpp::sexpp UNKNOWN IMPORTED)
    set_target_properties(sexpp::sexpp
      PROPERTIES
        INTERFACE_INCLUDE_DIRECTORIES "${SEXPP_INCLUDE_DIR}"
        IMPORTED_LINK_INTERFACE_LANGUAGES "CXX"
        IMPORTED_LOCATION "${SEXPP_LIBRARY}"
    )
  endif ()
  # The exported rnp targets reference this target name, see src/lib.
  set(SEXPP_TARGET sexpp::sexpp)
else (SYSTEM_LIBSEXPP)
# If system libsexpp is not used, we build sexpp static library
# If librnp is shared, libsexpp.a is a transient artifact which is hidden from
# the end user.
# If librnp is static we install libsexpp.a aside
  set(SAVED_BUILD_SHARED_LIBS ${BUILD_SHARED_LIBS})
  set(BUILD_SHARED_LIBS OFF)
  set(WITH_SEXP_CLI OFF)
  set(WITH_SEXP_TESTS OFF)
  set(CMAKE_INSTALL_DEFAULT_COMPONENT_NAME development)
  add_subdirectory(src/libsexpp EXCLUDE_FROM_ALL)
  set(BUILD_SHARED_LIBS ${SAVED_BUILD_SHARED_LIBS})
  set(SEXPP_TARGET sexpp)
endif ()

if (ENABLE_TPM)
  # TPM 2.0-backed secret keys need the tpm2-tss ESAPI and TCTI loader
  # development packages. Find them with pkg-config and fail clearly if any is
  # missing; the TPM sources are compiled only for ENABLE_TPM builds.
  find_package(PkgConfig QUIET)
  if (NOT PKG_CONFIG_FOUND)
    message(FATAL_ERROR
      "ENABLE_TPM requires pkg-config to locate the tpm2-tss libraries "
      "(tss2-esys, tss2-mu, tss2-tctildr). Install pkg-config and the tpm2-tss "
      "development package (libtss2-dev on Debian/Ubuntu, tpm2-tss-devel on "
      "Fedora) or set ENABLE_TPM=Off.")
  endif ()
  pkg_check_modules(TSS2 QUIET IMPORTED_TARGET tss2-esys tss2-mu tss2-tctildr)
  if (NOT TARGET PkgConfig::TSS2)
    message(FATAL_ERROR
      "ENABLE_TPM requires the tpm2-tss development libraries tss2-esys, "
      "tss2-mu and tss2-tctildr, which pkg-config could not find. Install the "
      "tpm2-tss development package (libtss2-dev on Debian/Ubuntu, tpm2-tss-devel "
      "on Fedora) or set ENABLE_TPM=Off.")
  endif ()
  # Some pkg-config files (tss2-esys puts -L after -l) make FindPkgConfig
  # leave a library as a bare -l name. Resolve any such name against the
  # reported library directories so the link interface carries a path.
  get_target_property(_tss2_link_libs PkgConfig::TSS2 INTERFACE_LINK_LIBRARIES)
  set(_tss2_resolved "")
  foreach(_tss2_lib IN LISTS _tss2_link_libs)
    if (NOT IS_ABSOLUTE "${_tss2_lib}" AND NOT _tss2_lib MATCHES "^-")
      find_library(_tss2_lib_path
        NAMES "${_tss2_lib}"
        HINTS ${TSS2_LIBRARY_DIRS}
        NO_DEFAULT_PATH)
      if (_tss2_lib_path)
        list(APPEND _tss2_resolved "${_tss2_lib_path}")
        continue ()
      endif ()
    endif ()
    list(APPEND _tss2_resolved "${_tss2_lib}")
  endforeach()
  if (_tss2_resolved)
    set_property(TARGET PkgConfig::TSS2 PROPERTY INTERFACE_LINK_LIBRARIES "${_tss2_resolved}")
  endif ()
  execute_process(COMMAND "${PKG_CONFIG_EXECUTABLE}" --modversion tss2-esys
    OUTPUT_VARIABLE _TSS2_VERSION OUTPUT_STRIP_TRAILING_WHITESPACE)
  message(STATUS "TPM 2.0 support is enabled (tpm2-tss ${_TSS2_VERSION})")
else ()
  message(STATUS "TPM 2.0 support is disabled (ENABLE_TPM=Off)")
endif ()

# nlohmann/json is vendored as a single-header under src/lib/nlohmann/.
# json-utils.h does `#include <nlohmann/json.hpp>`; src/lib/CMakeLists.txt
# adds src/lib/nlohmann to the include path. No external dependency, no
# FetchContent, no install rules.

add_subdirectory(src/lib)
add_subdirectory(src/rnp)
add_subdirectory(src/rnpkeys)
add_subdirectory(src/rnpsop)

# Generates the AsciiDoc option summary fragments checked in next to the man
# page sources, so `--help` and man documentation share one option definition.
add_executable(rnp-cli-docgen
  src/cli/cli_docgen.cpp
  src/cli/cli_options.cpp
)
target_include_directories(rnp-cli-docgen
  PRIVATE
    "${PROJECT_SOURCE_DIR}/include"
    "${PROJECT_SOURCE_DIR}/src"
    "${PROJECT_SOURCE_DIR}/src/lib"
    "${PROJECT_BINARY_DIR}/src/lib"
    "${PROJECT_SOURCE_DIR}/src/common"
)
target_link_libraries(rnp-cli-docgen PRIVATE librnp)
if(BUILD_SHARED_LIBS)
  # Internal librnp symbols are hidden from the shared library, so compile the
  # common objects and the registry directly into the generator, as the rnp
  # CLI does. Static builds get both from librnp.a; adding the objects there
  # as well would define them twice and break lld-link.
  target_sources(rnp-cli-docgen PRIVATE src/lib/crypto/alg_registry.cpp
                                         $<TARGET_OBJECTS:rnp-common>)
endif()

# Capability-matrix and CBOM generators (issues #2645 / #2646).
# Developer targets: `capability-matrix` regenerates the in-tree
# docs/algorithm-capability-matrix.md from the algorithm registry; `cbom`
# writes rnp-<version>-<backend>-cbom.json into the build directory. Both
# consume the `rnp --capabilities` report of this build tree. Release build
# scripts invoke the generators directly and validate the attached files.
find_package(Python3 COMPONENTS Interpreter QUIET)
if(Python3_EXECUTABLE AND TARGET rnp)
  add_custom_target(capability-matrix
    COMMAND "${Python3_EXECUTABLE}"
            "${PROJECT_SOURCE_DIR}/tools/generate-capability-matrix.py"
            --rnp "$<TARGET_FILE:rnp>"
            --output "${PROJECT_SOURCE_DIR}/docs/algorithm-capability-matrix.md"
    COMMENT "Regenerating docs/algorithm-capability-matrix.md from the algorithm registry"
    VERBATIM
  )
  add_custom_target(cbom
    COMMAND "${Python3_EXECUTABLE}"
            "${PROJECT_SOURCE_DIR}/tools/generate-cbom.py"
            --rnp "$<TARGET_FILE:rnp>"
            --output-dir "${CMAKE_BINARY_DIR}"
    COMMENT "Generating the CycloneDX CBOM into the build directory"
    VERBATIM
  )
endif()

# build tests, if desired
if (BUILD_TESTING)
  # Googletest source path
  if (NOT GTEST_SOURCES)
    set(GTEST_SOURCES "" CACHE STRING
    "Path to the Googletest sources in case of download or linking to the precompiled library is disabled."
    FORCE
    )
  else()
    # Canonicalize path to the Googletest sources.
    get_filename_component(GTEST_SOURCES_FULL ${GTEST_SOURCES} REALPATH)
    set(GTEST_SOURCES ${GTEST_SOURCES_FULL})
  endif()
  add_subdirectory(src/tests)
endif()

# benchmarks, if desired. Off by default: a normal (and CI) build is
# unaffected. See docs/benchmarks.adoc.
option(BUILD_BENCHMARKS "Build rnp-bench (google/benchmark harness over the FFI)" OFF)
if (BUILD_BENCHMARKS)
  add_subdirectory(src/benchmarks)
endif()


# cpack packaging (RPM etc)
include(cmake/packaging.cmake)
