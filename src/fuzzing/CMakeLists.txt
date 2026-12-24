# Copyright (c) 2020, 2024 Ribose Inc.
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

# Fuzz targets link against the librnp target that the top-level CMakeLists
# has already configured for the selected CRYPTO_BACKEND (botan or openssl).
# Only the g10 key-store fuzzer needs the static rnp target because it calls
# into internal rnp::KeyStore APIs that are not exported from the shared
# library; librnp-static carries the backend dependency on its own, so no
# explicit Botan::Botan / OpenSSL::Crypto link is required here.
if(NOT DEFINED ENV{LIB_FUZZING_ENGINE})
  add_compile_options(-fsanitize=fuzzer-no-link)
  add_link_options(-fsanitize=fuzzer)
else()
  # This section is used by OSS-Fuzz
  add_link_options($ENV{LIB_FUZZING_ENGINE})
  if($ENV{FUZZING_ENGINE} STREQUAL "afl")
    link_libraries(-stdlib=libc++)
  endif()
endif()

add_executable(fuzz_dump dump.c)

target_include_directories(fuzz_dump
  PRIVATE
    "${PROJECT_SOURCE_DIR}/src"
    "${PROJECT_SOURCE_DIR}/src/lib"
)

target_link_libraries(fuzz_dump
  PRIVATE
    librnp
)

add_executable(fuzz_keyring keyring.c)

target_include_directories(fuzz_keyring
  PRIVATE
    "${PROJECT_SOURCE_DIR}/src"
    "${PROJECT_SOURCE_DIR}/src/lib"
)

target_link_libraries(fuzz_keyring
  PRIVATE
    librnp
)

add_executable(fuzz_keyimport keyimport.c)

target_include_directories(fuzz_keyimport
  PRIVATE
    "${PROJECT_SOURCE_DIR}/src"
    "${PROJECT_SOURCE_DIR}/src/lib"
)

target_link_libraries(fuzz_keyimport
  PRIVATE
    librnp
)

add_executable(fuzz_sigimport sigimport.c)

target_include_directories(fuzz_sigimport
  PRIVATE
    "${PROJECT_SOURCE_DIR}/src"
    "${PROJECT_SOURCE_DIR}/src/lib"
)

target_link_libraries(fuzz_sigimport
  PRIVATE
    librnp
)

add_executable(fuzz_verify verify.c)

target_include_directories(fuzz_verify
  PRIVATE
    "${PROJECT_SOURCE_DIR}/src"
    "${PROJECT_SOURCE_DIR}/src/lib"
)

target_link_libraries(fuzz_verify
  PRIVATE
    librnp
)

add_executable(fuzz_verify_detached verify_detached.c)

target_include_directories(fuzz_verify_detached
  PRIVATE
    "${PROJECT_SOURCE_DIR}/src"
    "${PROJECT_SOURCE_DIR}/src/lib"
)

target_link_libraries(fuzz_verify_detached
  PRIVATE
    librnp
)

add_executable(fuzz_ffi_ops ffi_ops.c)

target_include_directories(fuzz_ffi_ops
  PRIVATE
    "${PROJECT_SOURCE_DIR}/src"
    "${PROJECT_SOURCE_DIR}/src/lib"
)

target_link_libraries(fuzz_ffi_ops
  PRIVATE
    librnp
)

add_executable(fuzz_keyring_kbx keyring_kbx.c)

target_include_directories(fuzz_keyring_kbx
  PRIVATE
    "${PROJECT_SOURCE_DIR}/src"
    "${PROJECT_SOURCE_DIR}/src/lib"
)

target_link_libraries(fuzz_keyring_kbx
  PRIVATE
    librnp
)

# The g10 key-store fuzzer needs the G10 key store, which is not there in a
# build with ENABLE_G10=Off (see issue #2252).
if(ENABLE_G10)
  add_executable(fuzz_keyring_g10 keyring_g10.cpp)

  set_target_properties(fuzz_keyring_g10 PROPERTIES CXX_STANDARD 20)

  target_include_directories(fuzz_keyring_g10
    PRIVATE
      "${PROJECT_SOURCE_DIR}/src"
      "${PROJECT_SOURCE_DIR}/src/lib"
  )

  target_link_libraries(fuzz_keyring_g10
    PRIVATE
      librnp-static
  )

  # keyring_g10.cpp includes internal headers that pull in backend-specific
  # cryptography headers; librnp-static links the backend privately, so its
  # include directories do not propagate to this target. The Botan target is
  # created in src/lib, which is added after this directory, so the check must
  # not use if(TARGET); it is GLOBAL (see FindBotan.cmake) and this is a no-op
  # for the OpenSSL backend, whose headers reach here through the system paths.
  if (CRYPTO_BACKEND STREQUAL "botan")
    target_link_libraries(fuzz_keyring_g10 PRIVATE Botan::Botan)
  endif ()
endif()

add_executable(fuzz_encrypt_roundtrip encrypt_roundtrip.c)

target_include_directories(fuzz_encrypt_roundtrip
  PRIVATE
    "${PROJECT_SOURCE_DIR}/src"
    "${PROJECT_SOURCE_DIR}/src/lib"
)

target_link_libraries(fuzz_encrypt_roundtrip
  PRIVATE
    librnp
)

add_executable(fuzz_keymgmt keymgmt.c)

target_include_directories(fuzz_keymgmt
  PRIVATE
    "${PROJECT_SOURCE_DIR}/src"
    "${PROJECT_SOURCE_DIR}/src/lib"
)

target_link_libraries(fuzz_keymgmt
  PRIVATE
    librnp
)

# The smartcard parser fuzzer exercises internal parsing helpers that are not
# exported from the shared library, so it links the static library.
add_executable(fuzz_smartcard smartcard.cpp)

set_target_properties(fuzz_smartcard PROPERTIES CXX_STANDARD 20)

target_include_directories(fuzz_smartcard
  PRIVATE
    "${PROJECT_SOURCE_DIR}/src"
    "${PROJECT_SOURCE_DIR}/src/lib"
)

target_link_libraries(fuzz_smartcard
  PRIVATE
    librnp-static
)

if (ENABLE_SANITIZERS)
  set(RNP_FUZZ_TARGETS fuzz_dump fuzz_keyring fuzz_keyimport fuzz_sigimport fuzz_verify fuzz_verify_detached fuzz_ffi_ops fuzz_keyring_kbx fuzz_encrypt_roundtrip fuzz_keymgmt fuzz_smartcard)
  if(ENABLE_G10)
    list(APPEND RNP_FUZZ_TARGETS fuzz_keyring_g10)
  endif()
  foreach(tgt ${RNP_FUZZ_TARGETS})
    set_target_properties(${tgt} PROPERTIES LINKER_LANGUAGE CXX)
  endforeach()
endif()
