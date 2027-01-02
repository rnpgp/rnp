# Copyright (c) 2018-2020 Ribose Inc.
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

if (BUILD_TESTING_GENERATORS)
  add_subdirectory(data/test_key_validity)
endif()

# fixture to copy the test data directory
add_test(
  NAME setupTestData
  COMMAND "${CMAKE_COMMAND}" -E copy_directory
          "${CMAKE_CURRENT_SOURCE_DIR}/data" "${CMAKE_CURRENT_BINARY_DIR}/data"
)
set_tests_properties(setupTestData PROPERTIES FIXTURES_SETUP testdata)
# Both the C++ and the Python suites take their test data from the copy made
# by the fixture, so the source tree may be read-only.
set(RNP_TEST_DATA_DIR "${CMAKE_CURRENT_BINARY_DIR}/data")

# rnp_tests
include(GoogleTest)
if (GTEST_SOURCES)
  # use Googletest sources if specified
  add_subdirectory(${GTEST_SOURCES}
    ${CMAKE_CURRENT_BINARY_DIR}/googletest-build
    EXCLUDE_FROM_ALL)
  set(GTestMain gtest_main)
elseif (NOT DOWNLOAD_GTEST)
  # use preinstalled googletest
  find_package(GTest REQUIRED)
  set(GTestMain GTest::Main)
else()
  if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU" AND CMAKE_CXX_COMPILER_VERSION VERSION_LESS_EQUAL "4.8.5")
    set(GTEST_GIT_TAG "c43f710")
  else()
    set(GTEST_GIT_TAG "HEAD")
  endif()
  # download and build googletest
  FetchContent_Declare(googletest
    GIT_REPOSITORY  https://github.com/google/googletest.git
    GIT_TAG         "${GTEST_GIT_TAG}"
  )
  # maintain compiler/linker settings on Windows
  set(gtest_force_shared_crt ON CACHE BOOL "" FORCE)
  # explicitly disable unneeded gmock build
  set(BUILD_GMOCK OFF CACHE BOOL "" FORCE)
  FetchContent_MakeAvailable(googletest)
  set(GTestMain gtest_main)
endif()

if (CRYPTO_BACKEND_BOTAN3)
  find_package(Botan 3.0.0 REQUIRED)
elseif (CRYPTO_BACKEND_BOTAN)
  find_package(Botan 2.14.0 REQUIRED)
  if(Botan_VERSION VERSION_GREATER_EQUAL 3.0.0)
    set(CRYPTO_BACKEND_BOTAN3 1)
  endif()
endif()
if (CRYPTO_BACKEND_LOWERCASE STREQUAL "openssl")
  find_package(OpenSSL 1.1.1 REQUIRED)
endif()

if(NOT CMAKE_CXX_STANDARD OR CMAKE_CXX_STANDARD LESS 14)
  if(NOT CMAKE_CXX_COMPILER_ID STREQUAL "GNU" OR CMAKE_CXX_COMPILER_VERSION VERSION_GREATER "4.8.5")
    set(CMAKE_CXX_STANDARD 14)
  endif()
endif()

if(CRYPTO_BACKEND_BOTAN3)
  set(CMAKE_CXX_STANDARD 20)
endif()

set(RNP_TEST_SOURCES
  ../cli/cli_options.cpp
  ../rnp/rnpcfg.cpp
  ../rnp/fficli.cpp
  ../rnp/key_listing.cpp
  ../rnp/rnp.cpp
  ../rnpkeys/audit.cpp
  ../rnpkeys/rnpkeys.cpp
  ../rnpkeys/main.cpp
  ../rnpkeys/tui.cpp
  ../fuzzing/keyring.c
  ../fuzzing/keyring_kbx.c
  ../fuzzing/keyimport.c
  ../fuzzing/sigimport.c
  ../fuzzing/dump.c
  ../fuzzing/verify_detached.c
  ../fuzzing/verify.c
  ../fuzzing/ffi_ops.c
  ../fuzzing/smartcard.cpp
  algorithm-registry.cpp
  audit.cpp
  key-listing.cpp
  cipher.cpp
  cipher_cxx.cpp
  cli.cpp
  cli_options.cpp
  exportkey.cpp
  packet-metadata.cpp
  sig-subpacket.cpp
  replacement-key.cpp
  ffi.cpp
  ffi-enc.cpp
  ffi-external-decrypt.cpp
  ffi-sign.cpp
  ffi-uid.cpp
  receipts.cpp
  ffi-key-sig.cpp
  ffi-key-prop.cpp
  ffi-key.cpp
  ffi-smartcard.cpp
  smartcard.cpp
  pkcs11.cpp
  file-utils.cpp
  dll-verify.cpp
  generatekey.cpp
  kbx-nsigs-test.cpp
  key-add-userid.cpp
  key-grip.cpp
  key-prefs.cpp
  key-protect.cpp
  key-store-search.cpp
  passphrase-split.cpp
  key-unlock.cpp
  key-validate.cpp
  keyring-cache.cpp
  keyring-perf.cpp
  large-packet.cpp
  large-mpi.cpp
  load-g23.cpp
  load-kbx.cpp
  load-pgp.cpp
  log-switch.cpp
  thread-safety.cpp
  partial-length.cpp
  pipe.cpp
  psk.cpp
  pqc-legacy.cpp
  rnp_tests.cpp
  rng-randomness.cpp
  s2k-iterations.cpp
  security-profile.cpp
  security-policy-v2.cpp
  streams.cpp
  support.cpp
  user-prefs.cpp
  utils-hex2bin.cpp
  utils-rnpcfg.cpp
  exdsa_ecdhkem.cpp
  issues/1030.cpp
  issues/1115.cpp
  issues/1168.cpp
  issues/1171.cpp
  issues/2204.cpp
  issues/2468.cpp
  issues/2469.cpp
  issues/2397.cpp
  issues/2470.cpp
  issues/1770.cpp
  issues/2370.cpp
  issues/2223.cpp
  issues/1474.cpp
  issues/2353.cpp
  issues/1478.cpp
  issues/2675.cpp
  issues/2771.cpp
  issues/2834.cpp
  fuzz_keyring.cpp
  fuzz_keyring_kbx.cpp
  fuzz_keyimport.cpp
  fuzz_sigimport.cpp
  fuzz_dump.cpp
  fuzz_verify_detached.cpp
  fuzz_verify.cpp
  fuzz_ffi_ops.cpp
  )

if(ENABLE_CRYPTO_REFRESH)
  list(APPEND RNP_TEST_SOURCES
    hkdf.cpp)
endif()
if(ENABLE_PQC)
  list(APPEND RNP_TEST_SOURCES
    pqc.cpp)
endif()
# These test sources use the G10 key store and the sexpp library directly, so
# they are only built when the G10 key store is (ENABLE_G10, see issue #2252).
# The rest of the suite skips its G10 test cases at runtime instead.
if(ENABLE_G10)
  list(APPEND RNP_TEST_SOURCES
    ../fuzzing/keyring_g10.cpp
    load-g10.cpp
    issues/oss-fuzz-25489.cpp
    fuzz_keyring_g10.cpp)
endif()
if(ENABLE_TPM)
  list(APPEND RNP_TEST_SOURCES
    tpm.cpp)
endif()

add_executable(rnp_tests ${RNP_TEST_SOURCES})

find_package(Threads REQUIRED)

if(MSVC)

  find_path(GETOPT_INCLUDE_DIR
    NAMES getopt.h
  )
  find_library(GETOPT_LIBRARY
    NAMES getopt
  )
  find_path(DIRENT_INCLUDE_DIR
    NAMES dirent.h
  )
  target_include_directories(rnp_tests
    PRIVATE
      "${GETOPT_INCLUDE_DIR}"
      "${DIRENT_INCLUDE_DIR}"
    )
  target_link_libraries(rnp_tests
    PRIVATE
      # shlwapi is resolved by the linker from the per-architecture Windows SDK
      # library paths; the old GetUMWindowsSDKLibraryDir probing returned an
      # empty dir on the ARM64 images, leaving SHLWAPI_LIBRARY NOTFOUND.
      shlwapi
      "${GETOPT_LIBRARY}"
    )
endif()
if (CRYPTO_BACKEND_BOTAN)
  get_target_property(BOTAN_INCLUDE_DIRS Botan::Botan INTERFACE_INCLUDE_DIRECTORIES)
endif()
target_include_directories(rnp_tests
  PRIVATE
    "${PROJECT_SOURCE_DIR}/src"
    "${PROJECT_SOURCE_DIR}/src/lib"
    "${BOTAN_INCLUDE_DIRS}"
)
set(RNP_TESTS_LIBS librnp-static ${GTestMain})
if(ENABLE_G10)
  target_include_directories(rnp_tests PRIVATE "${SEXPP_INCLUDE_DIRS}")
  list(APPEND RNP_TESTS_LIBS sexpp)
endif()
target_link_libraries(rnp_tests
  PRIVATE
    ${RNP_TESTS_LIBS}
    Threads::Threads
)
if(ENABLE_TPM)
  # tpm.cpp uses the ESAPI directly to extend a PCR when exercising TPM policies
  target_link_libraries(rnp_tests PRIVATE PkgConfig::TSS2)
endif()
if (CRYPTO_BACKEND_LOWERCASE STREQUAL "openssl")
  target_link_libraries(rnp_tests PRIVATE OpenSSL::Crypto)
endif()

# In-tree PKCS#11 test module for the PKCS#11 tests: it implements the
# Cryptoki entry points for the post-quantum mechanisms (CKM_ML_DSA,
# CKM_ML_KEM, C_DecapsulateKey) and for the curve key types (CKK_EC_MONTGOMERY,
# CKK_EC_EDWARDS, CKK_EC), where SoftHSM2 2.7 has no Montgomery-curve key
# objects. The post-quantum operations delegate the cryptography to callbacks
# in the test process (see pkcs11_test_module.h); the curve operations use the
# crypto backend directly. The test binary loads the module with dlopen() by
# its full path, so it is built as a shared object (MODULE) with default
# symbol visibility.
if (NOT WIN32)
  add_library(pkcs11-test-module MODULE pkcs11_test_module.cpp)
  target_include_directories(pkcs11-test-module
    PRIVATE
      "${PROJECT_SOURCE_DIR}/include"
      "${PROJECT_SOURCE_DIR}/src/lib"
  )
  target_compile_definitions(pkcs11-test-module
    PRIVATE
      $<$<BOOL:${ENABLE_CRYPTO_REFRESH}>:ENABLE_CRYPTO_REFRESH>
  )
  if (CRYPTO_BACKEND_BOTAN)
    target_compile_definitions(pkcs11-test-module PRIVATE CRYPTO_BACKEND_BOTAN)
    target_link_libraries(pkcs11-test-module PRIVATE Botan::Botan)
  else()
    target_compile_definitions(pkcs11-test-module PRIVATE CRYPTO_BACKEND_OPENSSL)
    target_link_libraries(pkcs11-test-module PRIVATE OpenSSL::Crypto)
  endif()
  set_target_properties(pkcs11-test-module PROPERTIES
    PREFIX ""
    CXX_VISIBILITY_PRESET default
    CXX_STANDARD 14
    CXX_STANDARD_REQUIRED ON
  )
  add_dependencies(rnp_tests pkcs11-test-module)
  target_compile_definitions(rnp_tests
    PRIVATE
      RNP_PKCS11_TEST_MODULE="$<TARGET_FILE:pkcs11-test-module>"
      RNP_TEST_PKCS11_MODULE_PATH="$<TARGET_FILE:pkcs11-test-module>"
  )
endif()

file(TO_CMAKE_PATH "${PROJECT_SOURCE_DIR}" RNP_TEST_SOURCE_DIR)

target_compile_definitions(rnp_tests
  PRIVATE
    RNP_RUN_TESTS
    RNP_STATIC
    RNP_SOURCE_DIR="${RNP_TEST_SOURCE_DIR}"
    # let the crypto-refresh/pqc-gated test files see the feature flags
    $<$<BOOL:${ENABLE_CRYPTO_REFRESH}>:ENABLE_CRYPTO_REFRESH>
    $<$<BOOL:${ENABLE_PQC}>:ENABLE_PQC>
    $<$<BOOL:${ENABLE_PERSISTENT_SYMMETRIC_KEYS}>:ENABLE_PERSISTENT_SYMMETRIC_KEYS>
    $<$<BOOL:${ENABLE_AEAD_GCM}>:ENABLE_AEAD_GCM>
    $<$<BOOL:${ENABLE_TPM}>:ENABLE_TPM>
)

if (ENABLE_TEST_STACKTRACE)
  if (UNIX)
    target_compile_definitions(rnp_tests PRIVATE RNP_TEST_STACKTRACE)
    if (NOT APPLE)
      # Make symbols visible to backtrace_symbols_fd() on Linux.
      target_link_options(rnp_tests PRIVATE -rdynamic)
    endif()
  else()
    message(WARNING "ENABLE_TEST_STACKTRACE is supported on POSIX only; ignored here.")
  endif()
endif()

# Centos 7 with CLang 7.0.1 reports strange memory leak in GoogleTest, maybe there is a better solution
if (NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang" OR CMAKE_CXX_COMPILER_VERSION VERSION_GREATER 7.0.1)
  set_target_properties(rnp_tests PROPERTIES CXX_VISIBILITY_PRESET hidden)
endif()

# Issue #2347: on Windows the stack size of a process is decided at link time,
# so a limited-stack run has to be baked into the executable instead of being
# applied from the shell, as the ulimit -s of the Linux leg does.
if (RNP_TEST_STACK_SIZE)
  if (MSVC)
    target_link_options(rnp_tests PRIVATE "/STACK:${RNP_TEST_STACK_SIZE}")
  elseif (MINGW)
    target_link_options(rnp_tests PRIVATE "-Wl,--stack,${RNP_TEST_STACK_SIZE}")
  else()
    message(WARNING
      "RNP_TEST_STACK_SIZE is only supported on Windows (MSVC and MinGW); it is ignored here."
    )
  endif()
endif()

gtest_discover_tests(rnp_tests
  PROPERTIES
    FIXTURES_REQUIRED testdata
    TIMEOUT 3000
    ENVIRONMENT "RNP_TEST_DATA=${RNP_TEST_DATA_DIR}"
)

# cli_tests
# Note that we do this call early because Google Test will also do
# this but with less strict version requirements, which will cause
# problems for us.
find_package(Python3 COMPONENTS Interpreter)
find_package(GnuPG 2.2 COMPONENTS gpg gpgconf)
function(add_cli_test suite)
  set(_test_name cli_tests-${suite})
  add_test(
    NAME ${_test_name}
    COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/cli_tests.py" -v -d "${suite}"
  )
  set(_env)
  list(APPEND _env
    "RNP_TESTS_RNP_PATH=$<TARGET_FILE:rnp>"
    "RNP_TESTS_RNPKEYS_PATH=$<TARGET_FILE:rnpkeys>"
    "RNP_TESTS_RNPSOP_PATH=$<TARGET_FILE:rnpsop>"
    "RNP_TESTS_GPG_PATH=${GPG_EXECUTABLE}"
    "RNP_TESTS_GPGCONF_PATH=${GPGCONF_EXECUTABLE}"
    "RNP_TEST_DATA=${RNP_TEST_DATA_DIR}"
  )
  if (NOT ENABLE_G10)
    # Let the CLI tests skip the cases which need the G10 key store.
    list(APPEND _env "RNP_TESTS_NO_G10=1")
  endif()
  if (CRYPTO_BACKEND_OPENSSL)
    get_filename_component(ossl_root "${OPENSSL_INCLUDE_DIR}" DIRECTORY)
    list(APPEND _env
      "RNP_TESTS_OPENSSL_ROOT=${ossl_root}"
    )
  endif()
  if (CRYPTO_BACKEND_BOTAN AND BOTAN_INCLUDE_DIRS)
    # Let the backend version test compare against the botan binary of the
    # installation rnp was built with, ahead of whatever botan is first in PATH
    list(GET BOTAN_INCLUDE_DIRS 0 _botan_include_dir)
    if (EXISTS "${_botan_include_dir}")
      get_filename_component(botan_root "${_botan_include_dir}" DIRECTORY)
      get_filename_component(_botan_include_name "${_botan_include_dir}" NAME)
      if (NOT _botan_include_name STREQUAL "include")
        # distro packages put the headers in <prefix>/include/botan-3
        get_filename_component(botan_root "${botan_root}" DIRECTORY)
      endif()
      list(APPEND _env
        "RNP_TESTS_BOTAN_ROOT=${botan_root}"
      )
    endif()
  endif()

  set_tests_properties(${_test_name} PROPERTIES
    TIMEOUT 3000
    FIXTURES_REQUIRED testdata
    ENVIRONMENT "${_env}"
  )
endfunction()
# get a list of test suites
execute_process(
  COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/cli_tests.py" -ls
  RESULT_VARIABLE _ec
  OUTPUT_VARIABLE suitelist
  OUTPUT_STRIP_TRAILING_WHITESPACE
)
if (NOT _ec EQUAL 0)
  message(FATAL_ERROR "Failed to retrieve test suite list for cli_tests")
endif()
# convert to a CMake list
string(REGEX REPLACE ";" "\\\\;" suitelist "${suitelist}")
string(REGEX REPLACE "\n" ";" suitelist "${suitelist}")
# create a CTest test for each suite
foreach(suite IN LISTS suitelist)
  add_cli_test("${suite}")
endforeach()

# capability-matrix / CBOM generator tests (issues #2645, #2646):
# determinism, registry consistency and CycloneDX 1.6 schema validity.
# The schema is fetched from the CycloneDX specification repo at test time
# and cached; without network (or jsonschema) the test degrades to the
# structural checks and says so.
if(Python3_EXECUTABLE)
  add_test(
    NAME capability-generators
    COMMAND "${Python3_EXECUTABLE}"
            "${CMAKE_CURRENT_SOURCE_DIR}/capability_generators.py"
            --rnp "$<TARGET_FILE:rnp>"
            --tools "${PROJECT_SOURCE_DIR}/tools"
            --schema-cache "${CMAKE_CURRENT_BINARY_DIR}/cbom-schema-cache"
  )
  set_tests_properties(capability-generators PROPERTIES TIMEOUT 300)

  # Cross-binding conformance corpus validation (issue #2984): manifest and
  # fixture integrity, expected metadata and the generated coverage matrix.
  add_test(
    NAME conformance-corpus
    COMMAND "${Python3_EXECUTABLE}"
            "${CMAKE_CURRENT_SOURCE_DIR}/conformance_corpus.py"
            --rnpkeys "$<TARGET_FILE:rnpkeys>"
            --rnpsop "$<TARGET_FILE:rnpsop>"
            --rnp "$<TARGET_FILE:rnp>"
  )
  set_tests_properties(conformance-corpus PROPERTIES TIMEOUT 300)

  # Golden CLI snapshots: every case runs the built binary in a fresh process
  # (so tests are re-entrant and never share getopt state) and compares the
  # normalized stdout, stderr and exit status against checked-in expectations
  # under golden_cli/expected/. Update after intentional behaviour changes with
  # `python3 src/tests/cli_golden_tests.py ... --update`.
  add_test(
    NAME cli-golden
    COMMAND "${Python3_EXECUTABLE}"
            "${CMAKE_CURRENT_SOURCE_DIR}/cli_golden_tests.py"
            --rnp "$<TARGET_FILE:rnp>"
            --rnpkeys "$<TARGET_FILE:rnpkeys>"
            --rnpsop "$<TARGET_FILE:rnpsop>"
  )
  set_tests_properties(cli-golden PROPERTIES TIMEOUT 600)

  # Consistency checks for duplicated CLI help/man option metadata and
  # algorithm name/default/capability projections.
  add_test(
    NAME cli-consistency
    COMMAND "${Python3_EXECUTABLE}"
            "${CMAKE_CURRENT_SOURCE_DIR}/cli_consistency.py"
            --rnp "$<TARGET_FILE:rnp>"
            --rnpkeys "$<TARGET_FILE:rnpkeys>"
            --source-root "${PROJECT_SOURCE_DIR}"
  )
  set_tests_properties(cli-consistency PROPERTIES TIMEOUT 300)
endif()
