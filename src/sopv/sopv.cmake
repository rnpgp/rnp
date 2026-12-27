# Copyright (c) 2026 Ribose Inc.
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

set(SOPV_RNP_OBJECTS $<TARGET_OBJECTS:librnp-obj>)
if (WIN32 AND BUILD_SHARED_LIBS)
  # librnp-obj is compiled with librnp_EXPORTS when shared libraries are
  # enabled, which adds __declspec(dllexport) to every RNP_API function. A
  # .def file cannot suppress those directives, so compile a static-flavoured
  # object set for sopv to keep only the sop_* exports.
  add_library(sopv-rnp-obj OBJECT)
  get_target_property(_sopv_rnp_sources librnp-obj SOURCES)
  target_sources(sopv-rnp-obj PRIVATE ${_sopv_rnp_sources})
  get_target_property(_sopv_rnp_includes librnp-obj INCLUDE_DIRECTORIES)
  if (_sopv_rnp_includes)
    target_include_directories(sopv-rnp-obj PRIVATE ${_sopv_rnp_includes})
  endif()
  get_target_property(_sopv_rnp_defs librnp-obj COMPILE_DEFINITIONS)
  if (_sopv_rnp_defs)
    list(REMOVE_ITEM _sopv_rnp_defs "librnp_EXPORTS")
    target_compile_definitions(sopv-rnp-obj PRIVATE ${_sopv_rnp_defs})
  endif()
  target_compile_definitions(sopv-rnp-obj PRIVATE RNP_STATIC)
  get_target_property(_sopv_rnp_opts librnp-obj COMPILE_OPTIONS)
  if (_sopv_rnp_opts)
    target_compile_options(sopv-rnp-obj PRIVATE ${_sopv_rnp_opts})
  endif()
  get_target_property(_sopv_rnp_libs librnp-obj LINK_LIBRARIES)
  if (_sopv_rnp_libs)
    target_link_libraries(sopv-rnp-obj PRIVATE ${_sopv_rnp_libs})
  endif()
  set_target_properties(sopv-rnp-obj PROPERTIES
    POSITION_INDEPENDENT_CODE ON
    CXX_VISIBILITY_PRESET hidden
  )
  set(SOPV_RNP_OBJECTS $<TARGET_OBJECTS:sopv-rnp-obj>)
endif()

add_library(sopv SHARED
  "${PROJECT_SOURCE_DIR}/src/sopv/sopv.cpp"
  ${SOPV_RNP_OBJECTS}
  $<TARGET_OBJECTS:rnp-common>
)

if(WIN32)
  target_sources(sopv PRIVATE "${PROJECT_SOURCE_DIR}/src/sopv/sopv.def")
  # sopv.def declares LIBRARY sopv; keep the DLL name matching it on MinGW.
  set_target_properties(sopv PROPERTIES PREFIX "")
endif()

set_target_properties(sopv PROPERTIES
  OUTPUT_NAME sopv
  VERSION 0.0.0
  SOVERSION ${SOPV_SOVERSION}
  POSITION_INDEPENDENT_CODE ON
  CXX_VISIBILITY_PRESET default
)
target_compile_definitions(sopv PRIVATE RNP_STATIC)

foreach (prop LINK_LIBRARIES INTERFACE_LINK_LIBRARIES INCLUDE_DIRECTORIES INTERFACE_INCLUDE_DIRECTORIES INTERFACE_COMPILE_DEFINITIONS)
  get_target_property(val librnp-obj ${prop})
  if (NOT val MATCHES "-NOTFOUND$")
    if (BUILD_SHARED_LIBS AND ENABLE_G10)
      list(REMOVE_ITEM val "$<LINK_ONLY:${SEXPP_TARGET}>")
    endif()
    set_property(TARGET sopv PROPERTY ${prop} ${val})
  endif()
endforeach()

if (TARGET OpenSSL::applink)
  target_link_libraries(sopv PRIVATE OpenSSL::applink)
endif()

target_include_directories(sopv
  PUBLIC
    "$<BUILD_INTERFACE:${PROJECT_SOURCE_DIR}/include>"
    "$<INSTALL_INTERFACE:include>"
  PRIVATE
    "${PROJECT_SOURCE_DIR}/src"
    "${PROJECT_SOURCE_DIR}/src/lib"
)

if (APPLE)
  target_link_options(sopv PRIVATE -Wl,-exported_symbols_list "${PROJECT_SOURCE_DIR}/src/sopv/libsopv.symbols")
  set_property(TARGET sopv PROPERTY LINK_DEPENDS "${PROJECT_SOURCE_DIR}/src/sopv/libsopv.symbols")
elseif(NOT WIN32)
  target_link_options(sopv PRIVATE "-Wl,--version-script=${PROJECT_SOURCE_DIR}/src/sopv/libsopv.vsc")
  set_property(TARGET sopv PROPERTY LINK_DEPENDS "${PROJECT_SOURCE_DIR}/src/sopv/libsopv.vsc")
endif()

include(GNUInstallDirs)
install(TARGETS sopv
  LIBRARY
    DESTINATION "${CMAKE_INSTALL_LIBDIR}"
    COMPONENT sopv
    NAMELINK_COMPONENT sopv_development
  ARCHIVE
    DESTINATION "${CMAKE_INSTALL_LIBDIR}"
    COMPONENT sopv_development
  RUNTIME
    DESTINATION "${CMAKE_INSTALL_BINDIR}"
    COMPONENT sopv
)
install(FILES "${PROJECT_SOURCE_DIR}/include/sopv.h"
  DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}"
  COMPONENT sopv_development
)

if (BUILD_TESTING)
  add_executable(sopv_test "${PROJECT_SOURCE_DIR}/src/sopv/sopv_test.c")
  target_include_directories(sopv_test PRIVATE "${PROJECT_SOURCE_DIR}/include")
  target_compile_definitions(sopv_test PRIVATE
    SOPV_TEST_DATA_DIR="${PROJECT_SOURCE_DIR}/src/tests/data"
    $<$<BOOL:${ENABLE_CRYPTO_REFRESH}>:SOPV_TEST_CRYPTO_REFRESH>)
  target_link_libraries(sopv_test PRIVATE sopv)
  # sopv is a C++ library: link the C test with the C++ driver so clang pulls
  # in the C++ part of the sanitizer runtime (ubsan_standalone_cxx) as well.
  set_target_properties(sopv_test PROPERTIES LINKER_LANGUAGE CXX)
  add_test(NAME sopv_test COMMAND sopv_test)
endif()
