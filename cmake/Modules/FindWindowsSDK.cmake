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

# FindWindowsSDK
# --------------
#
# Locate installed Windows SDK and Platform SDK trees.
#
# Windows 10 and later kits share one installation root (KitsRoot10) with a
# directory per version below Include/ and Lib/, while older SDKs register
# an installation folder each. The module collects every SDK it can find
# from the registry, the WindowsSDKDir environment variable and preferred
# install folders, newest first.
#
# Components:
#   tools - look for the SDK tools only; skip the Visual Studio version checks
#
# Result variables:
#   WINDOWSSDK_FOUND                true when at least one SDK was found
#   WINDOWSSDK_DIRS                 all SDK roots, newest first
#   WINDOWSSDK_LATEST_DIR           newest SDK root
#   WINDOWSSDK_LATEST_NAME          display name of the newest SDK
#   WINDOWSSDK_FOUND_PREFERENCE     true when a preferred SDK was reported
#   WINDOWSSDK_PREFERRED_DIR        preferred SDK root
#   WINDOWSSDK_PREFERRED_NAME       display name of the preferred SDK
#   WINDOWSSDK_PREFERRED_FIRST_DIRS preferred root(s) followed by the rest
#
# Helper functions:
#   windowssdk_name_lookup(<dir> <var>)
#     set <var> to the display name recorded for an SDK root, or NOTFOUND
#   windowssdk_build_lookup(<dir> <var>)
#     set <var> to the build number recorded for an SDK root, or NOTFOUND
#   get_windowssdk_from_component(<component> <var>)
#     set <var> to the SDK root containing <component>, or NOTFOUND
#   get_windowssdk_library_dirs(<dir> <var>)
#     set <var> to the existing library directories of an SDK root, or NOTFOUND
#   get_windowssdk_library_dirs_multiple(<var> <dir>...)
#     like get_windowssdk_library_dirs, combined for several SDK roots
#   get_windowssdk_include_dirs(<dir> <var>)
#   get_windowssdk_include_dirs_multiple(<var> <dir>...)
#     the include directory equivalents of the functions above
#   GetUMWindowsSDKLibraryDir(<var>)
#   GetUMWindowsSDKIncludeDir(<var>)
#     set <var> to the user-mode library/include directory of the latest SDK

function(_winsdk_reg_read _key _value _out)
  get_filename_component(_raw "[${_key};${_value}]" ABSOLUTE)
  if(_raw MATCHES "registry" OR _raw MATCHES "\\[")
    set(_raw "")
  endif()
  set(${_out} "${_raw}" PARENT_SCOPE)
endfunction()

function(_winsdk_reg_read_text _key _value _out)
  get_filename_component(_raw "[${_key};${_value}]" NAME)
  if(_raw MATCHES "registry" OR _raw MATCHES "\\[")
    set(_raw "")
  endif()
  set(${_out} "${_raw}" PARENT_SCOPE)
endfunction()

function(_winsdk_query_ms_sdk _ver _default_build _name_out _build_out _dir_out)
  set(_key "HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Microsoft SDKs\\Windows\\${_ver}")
  _winsdk_reg_read("${_key}" "InstallationFolder" _dir)
  set(_name "Windows SDK ${_ver}")
  set(_build "${_default_build}")
  _winsdk_reg_read_text("${_key}" "ProductName" _product)
  if(_product)
    string(APPEND _name " (${_product})")
  endif()
  _winsdk_reg_read_text("${_key}" "ProductVersion" _version)
  if(_version AND NOT _version MATCHES "\\.\\.")
    set(_build "${_version}")
    if(NOT _name MATCHES "${_version}")
      string(APPEND _name " (${_version})")
    endif()
  endif()
  set(${_name_out} "${_name}" PARENT_SCOPE)
  set(${_build_out} "${_build}" PARENT_SCOPE)
  set(${_dir_out} "${_dir}" PARENT_SCOPE)
endfunction()

function(_winsdk_platform_sdk_dirs _guid _out)
  set(_dirs)
  foreach(_hive HKEY_LOCAL_MACHINE HKEY_CURRENT_USER)
    _winsdk_reg_read("${_hive}\\SOFTWARE\\Microsoft\\MicrosoftSDK\\InstalledSDKs\\${_guid}"
      "Install Dir" _dir)
    if(_dir)
      list(APPEND _dirs "${_dir}")
    endif()
  endforeach()
  set(${_out} "${_dirs}" PARENT_SCOPE)
endfunction()

function(_winsdk_discover _names_out _builds_out _dirs_out
         _preferred_names_out _preferred_dirs_out _win10_versions_out)
  set(_names)
  set(_builds)
  set(_dirs)
  set(_preferred_names)
  set(_preferred_dirs)
  set(_win10_versions)

  macro(_winsdk_record _name _build _dir)
    if(NOT "${_dir}" STREQUAL "" AND EXISTS "${_dir}")
      get_filename_component(_wabs "${_dir}" ABSOLUTE)
      list(FIND _dirs "${_wabs}" _wpos)
      if(_wpos EQUAL -1)
        list(APPEND _dirs "${_wabs}")
        list(APPEND _names "${_name}")
        list(APPEND _builds "${_build}")
      endif()
    endif()
  endmacro()

  macro(_winsdk_record_preferred _name _dir)
    if(NOT "${_dir}" STREQUAL "" AND EXISTS "${_dir}")
      get_filename_component(_wabs "${_dir}" ABSOLUTE)
      list(FIND _preferred_dirs "${_wabs}" _wpos)
      if(_wpos EQUAL -1)
        list(APPEND _preferred_dirs "${_wabs}")
        list(APPEND _preferred_names "${_name}")
      endif()
      _winsdk_record("${_name}" "" "${_wabs}")
    endif()
  endmacro()

  set(_tools_only OFF)
  if("${WindowsSDK_FIND_COMPONENTS}" MATCHES "tools")
    set(_tools_only ON)
  endif()

  set(_modern_ok OFF)
  if(_tools_only)
    set(_modern_ok ON)
  elseif(MSVC)
    if(NOT MSVC_VERSION LESS 1700 AND
       NOT "${CMAKE_VS_PLATFORM_TOOLSET}" MATCHES "_xp" AND
       NOT "${CMAKE_VS_PLATFORM_TOOLSET}" STREQUAL "v100" AND
       NOT "${CMAKE_VS_PLATFORM_TOOLSET}" STREQUAL "v90")
      set(_modern_ok ON)
    endif()
  endif()

  set(_above_1200 OFF)
  if(_tools_only OR (MSVC AND MSVC_VERSION GREATER 1200))
    set(_above_1200 ON)
  endif()
  set(_above_1310 OFF)
  if(_tools_only OR (MSVC AND MSVC_VERSION GREATER 1310))
    set(_above_1310 ON)
  endif()
  set(_old_msvc OFF)
  if(_tools_only OR (MSVC AND MSVC_VERSION LESS 1600))
    set(_old_msvc ON)
  endif()
  set(_since_vs2013 OFF)
  if(_tools_only OR (MSVC AND NOT MSVC_VERSION LESS 1800))
    set(_since_vs2013 ON)
  endif()

  if(_above_1310)
    if(DEFINED ENV{WindowsSDKDir} AND NOT "$ENV{WindowsSDKDir}" STREQUAL "")
      _winsdk_record_preferred("WindowsSDKDir environment variable" "$ENV{WindowsSDKDir}")
    endif()
    if(_old_msvc)
      _winsdk_reg_read("HKEY_CURRENT_USER\\Software\\Microsoft\\Microsoft SDKs\\Windows"
        "CurrentInstallFolder" _current)
      _winsdk_record_preferred("Per-user current Windows SDK" "${_current}")
      _winsdk_reg_read("HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Microsoft SDKs\\Windows"
        "CurrentInstallFolder" _current)
      _winsdk_record_preferred("System-wide current Windows SDK" "${_current}")
    endif()
  endif()

  if(_above_1310)
    if(_modern_ok AND _since_vs2013)
      _winsdk_query_ms_sdk(v10.0A "" _n _b _d)
      _winsdk_record("${_n}" "${_b}" "${_d}")
      _winsdk_query_ms_sdk(v10.0 10.0.10240.0 _n _b _d)
      _winsdk_record("${_n}" "${_b}" "${_d}")

      _winsdk_reg_read("HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows Kits\\Installed Roots"
        "KitsRoot10" _kits10)
      if(_kits10 AND EXISTS "${_kits10}")
        get_filename_component(_kits10 "${_kits10}" ABSOLUTE)
        file(GLOB _kit_include LIST_DIRECTORIES true "${_kits10}/Include/10.0.*")
        foreach(_inc IN LISTS _kit_include)
          if(IS_DIRECTORY "${_inc}/um")
            get_filename_component(_ver "${_inc}" NAME)
            list(APPEND _win10_versions "${_ver}")
          endif()
        endforeach()
        list(REMOVE_DUPLICATES _win10_versions)
        list(SORT _win10_versions COMPARE NATURAL ORDER DESCENDING)
        foreach(_ver IN LISTS _win10_versions)
          _winsdk_record("Windows Kits 10 (Build ${_ver})" "${_ver}" "${_kits10}")
        endforeach()
      endif()
    endif()

    _winsdk_query_ms_sdk(v8.1A 8.1.51636 _n _b _d)
    _winsdk_record("${_n}" "${_b}" "${_d}")

    if(_modern_ok AND _since_vs2013)
      _winsdk_query_ms_sdk(v8.1 8.1.25984.0 _n _b _d)
      _winsdk_record("${_n}" "${_b}" "${_d}")
      _winsdk_reg_read("HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows Kits\\Installed Roots"
        "KitsRoot81" _kits81)
      _winsdk_record("Windows Kits 8.1" "8.1.25984.0" "${_kits81}")
    endif()

    if(_modern_ok)
      _winsdk_query_ms_sdk(v8.0A 8.0.50727 _n _b _d)
      _winsdk_record("${_n}" "${_b}" "${_d}")
      _winsdk_query_ms_sdk(v8.0 6.2.9200.16384 _n _b _d)
      _winsdk_record("${_n}" "${_b}" "${_d}")
      _winsdk_reg_read("HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows Kits\\Installed Roots"
        "KitsRoot" _kits8)
      _winsdk_record("Windows Kits 8.0" "6.2.9200.16384" "${_kits8}")
    endif()

    _winsdk_query_ms_sdk(v7.1A 7.1.51106 _n _b _d)
    _winsdk_record("${_n}" "${_b}" "${_d}")

    if(_modern_ok)
      _winsdk_query_ms_sdk(v7.1 7.1.7600.0.30514 _n _b _d)
      _winsdk_record("${_n}" "${_b}" "${_d}")
    endif()

    _winsdk_query_ms_sdk(v7.0A 6.1.7600.16385 _n _b _d)
    _winsdk_record("${_n}" "${_b}" "${_d}")
    _winsdk_query_ms_sdk(v7.0 6.1.7600.16385 _n _b _d)
    _winsdk_record("${_n}" "${_b}" "${_d}")
    _winsdk_query_ms_sdk(v6.1 6.1.6000.16384.10 _n _b _d)
    _winsdk_record("${_n}" "${_b}" "${_d}")
    _winsdk_query_ms_sdk(v6.0A 6.1.6723.1 _n _b _d)
    _winsdk_record("${_n}" "${_b}" "${_d}")
    _winsdk_query_ms_sdk(v6.0 6.0.6000.16384 _n _b _d)
    _winsdk_record("${_n}" "${_b}" "${_d}")
  endif()

  if(_above_1200)
    _winsdk_platform_sdk_dirs("D2FF9F89-8AA2-4373-8A31-C838BF4DBBE1" _platform_dirs)
    foreach(_dir IN LISTS _platform_dirs)
      _winsdk_record("Microsoft Platform SDK for Windows Server 2003 R2 (5.2.3790.2075.51)"
        "5.2.3790.2075.51" "${_dir}")
    endforeach()
    _winsdk_platform_sdk_dirs("8F9E5EF3-A9A5-491B-A889-C58EFFECE8B3" _platform_dirs)
    foreach(_dir IN LISTS _platform_dirs)
      _winsdk_record("Microsoft Platform SDK for Windows Server 2003 SP1 (5.2.3790.1830.15)"
        "5.2.3790.1830.15" "${_dir}")
    endforeach()
  endif()

  set(${_names_out} "${_names}" PARENT_SCOPE)
  set(${_builds_out} "${_builds}" PARENT_SCOPE)
  set(${_dirs_out} "${_dirs}" PARENT_SCOPE)
  set(${_preferred_names_out} "${_preferred_names}" PARENT_SCOPE)
  set(${_preferred_dirs_out} "${_preferred_dirs}" PARENT_SCOPE)
  set(${_win10_versions_out} "${_win10_versions}" PARENT_SCOPE)
endfunction()

_winsdk_discover(_winsdk_names _winsdk_builds _winsdk_dirs
  _winsdk_preferred_names _winsdk_preferred_dirs _winsdk_win10_versions)

if(CMAKE_SIZEOF_VOID_P MATCHES "8")
  if("${CMAKE_VS_PLATFORM_NAME}" STREQUAL "ARM")
    set(_winsdk_os_arch arm64)
    set(_winsdk_sdk_arch arm64)
    set(_winsdk_old_arch /arm64)
  else()
    set(_winsdk_os_arch x64)
    set(_winsdk_sdk_arch amd64)
    set(_winsdk_old_arch /x64)
  endif()
else()
  if("${CMAKE_VS_PLATFORM_NAME}" STREQUAL "ARM")
    set(_winsdk_os_arch arm)
    set(_winsdk_sdk_arch arm)
    set(_winsdk_old_arch /arm)
  else()
    set(_winsdk_os_arch x86)
    set(_winsdk_sdk_arch i386)
    set(_winsdk_old_arch "")
  endif()
endif()

foreach(_winsdk_var
  _winsdk_names
  _winsdk_builds
  _winsdk_dirs
  _winsdk_preferred_names
  _winsdk_preferred_dirs
  _winsdk_win10_versions
  _winsdk_os_arch
  _winsdk_sdk_arch
  _winsdk_old_arch)
  set(${_winsdk_var} "${${_winsdk_var}}" CACHE INTERNAL "FindWindowsSDK state" FORCE)
endforeach()

function(windowssdk_name_lookup _dir _out)
  get_filename_component(_abs "${_dir}" ABSOLUTE)
  list(FIND _winsdk_dirs "${_abs}" _pos)
  if(_pos EQUAL -1)
    set(_result NOTFOUND)
  else()
    list(GET _winsdk_names ${_pos} _result)
  endif()
  set(${_out} "${_result}" PARENT_SCOPE)
endfunction()

function(windowssdk_build_lookup _dir _out)
  get_filename_component(_abs "${_dir}" ABSOLUTE)
  list(FIND _winsdk_dirs "${_abs}" _pos)
  if(_pos EQUAL -1)
    set(_result NOTFOUND)
  else()
    list(GET _winsdk_builds ${_pos} _result)
  endif()
  set(${_out} "${_result}" PARENT_SCOPE)
endfunction()

set(WINDOWSSDK_DIRS)
if(_winsdk_dirs)
  list(GET _winsdk_dirs 0 WINDOWSSDK_LATEST_DIR)
  windowssdk_name_lookup("${WINDOWSSDK_LATEST_DIR}" WINDOWSSDK_LATEST_NAME)
  set(WINDOWSSDK_DIRS ${_winsdk_dirs})

  set(WINDOWSSDK_PREFERRED_DIR "${WINDOWSSDK_LATEST_DIR}")
  set(WINDOWSSDK_PREFERRED_NAME "${WINDOWSSDK_LATEST_NAME}")
  set(WINDOWSSDK_PREFERRED_FIRST_DIRS ${WINDOWSSDK_DIRS})
  set(WINDOWSSDK_FOUND_PREFERENCE OFF)
endif()

if(_winsdk_preferred_dirs)
  list(GET _winsdk_preferred_dirs 0 WINDOWSSDK_PREFERRED_DIR)
  windowssdk_name_lookup("${WINDOWSSDK_PREFERRED_DIR}" WINDOWSSDK_PREFERRED_NAME)
  set(WINDOWSSDK_PREFERRED_FIRST_DIRS ${_winsdk_preferred_dirs} ${WINDOWSSDK_DIRS})
  list(REMOVE_DUPLICATES WINDOWSSDK_PREFERRED_FIRST_DIRS)
  set(WINDOWSSDK_FOUND_PREFERENCE ON)
endif()

include(FindPackageHandleStandardArgs)
find_package_handle_standard_args(WindowsSDK
  "No compatible version of the Windows SDK or Platform SDK found."
  WINDOWSSDK_DIRS)

function(get_windowssdk_from_component _component _var)
  file(TO_CMAKE_PATH "${_component}" _component)
  get_filename_component(_component "${_component}" ABSOLUTE)
  set(_result NOTFOUND)
  foreach(_sdk IN LISTS WINDOWSSDK_DIRS)
    get_filename_component(_sdk "${_sdk}" ABSOLUTE)
    file(RELATIVE_PATH _rel "${_sdk}" "${_component}")
    if(NOT _rel MATCHES "[.][.]")
      set(_result "${_sdk}")
      break()
    endif()
  endforeach()
  set(${_var} "${_result}" PARENT_SCOPE)
endfunction()

function(get_windowssdk_library_dirs _winsdk_dir _var)
  set(_paths
    "lib${_winsdk_old_arch}"
    "lib/${_winsdk_sdk_arch}"
    "lib/w2k/${_winsdk_sdk_arch}"
    "lib/wxp/${_winsdk_sdk_arch}"
    "lib/wnet/${_winsdk_sdk_arch}")
  foreach(_ver wlh win7 win8 winv6.3)
    list(APPEND _paths
      "lib/${_ver}/${_winsdk_sdk_arch}"
      "lib/${_ver}/um/${_winsdk_os_arch}"
      "lib/${_ver}/km/${_winsdk_os_arch}")
  endforeach()
  foreach(_mode umdf kmdf)
    file(GLOB _wdf RELATIVE "${_winsdk_dir}"
      "${_winsdk_dir}/lib/wdf/${_mode}/${_winsdk_os_arch}/*")
    foreach(_sub IN LISTS _wdf)
      list(APPEND _paths "${_sub}")
    endforeach()
  endforeach()
  foreach(_ver IN LISTS _winsdk_win10_versions)
    foreach(_part um km ucrt mmos)
      list(APPEND _paths "lib/${_ver}/${_part}/${_winsdk_os_arch}")
    endforeach()
  endforeach()

  set(_dirs)
  foreach(_path IN LISTS _paths)
    file(GLOB _libs "${_winsdk_dir}/${_path}/*.lib")
    if(_libs)
      list(APPEND _dirs "${_winsdk_dir}/${_path}")
    endif()
  endforeach()
  if(_dirs)
    list(REMOVE_DUPLICATES _dirs)
  else()
    set(_dirs NOTFOUND)
  endif()
  set(${_var} ${_dirs} PARENT_SCOPE)
endfunction()

function(get_windowssdk_include_dirs _winsdk_dir _var)
  set(_parts shared um winrt km wdf mmos ucrt)
  set(_paths Include)
  foreach(_part IN LISTS _parts)
    list(APPEND _paths "Include/${_part}")
  endforeach()
  foreach(_ver IN LISTS _winsdk_win10_versions)
    foreach(_part IN LISTS _parts)
      list(APPEND _paths "Include/${_ver}/${_part}")
    endforeach()
  endforeach()

  set(_dirs)
  foreach(_path IN LISTS _paths)
    file(GLOB _headers "${_winsdk_dir}/${_path}/*.h")
    if(_headers)
      list(APPEND _dirs "${_winsdk_dir}/${_path}")
    endif()
  endforeach()
  if(_dirs)
    list(REMOVE_DUPLICATES _dirs)
  else()
    set(_dirs NOTFOUND)
  endif()
  set(${_var} ${_dirs} PARENT_SCOPE)
endfunction()

function(get_windowssdk_library_dirs_multiple _var)
  set(_dirs)
  foreach(_sdk IN LISTS ARGN)
    get_windowssdk_library_dirs("${_sdk}" _one)
    if(NOT "${_one}" STREQUAL "NOTFOUND")
      list(APPEND _dirs ${_one})
    endif()
  endforeach()
  if(_dirs)
    list(REMOVE_DUPLICATES _dirs)
  else()
    set(_dirs NOTFOUND)
  endif()
  set(${_var} ${_dirs} PARENT_SCOPE)
endfunction()

function(get_windowssdk_include_dirs_multiple _var)
  set(_dirs)
  foreach(_sdk IN LISTS ARGN)
    get_windowssdk_include_dirs("${_sdk}" _one)
    if(NOT "${_one}" STREQUAL "NOTFOUND")
      list(APPEND _dirs ${_one})
    endif()
  endforeach()
  if(_dirs)
    list(REMOVE_DUPLICATES _dirs)
  else()
    set(_dirs NOTFOUND)
  endif()
  set(${_var} ${_dirs} PARENT_SCOPE)
endfunction()

function(GetUMWindowsSDKLibraryDir _var)
  get_windowssdk_library_dirs("${WINDOWSSDK_LATEST_DIR}" _lib_dirs)
  set(_match)
  foreach(_dir IN LISTS _lib_dirs)
    if(_dir MATCHES "[\\/]um([\\/]|$)")
      set(_match "${_dir}")
      break()
    endif()
  endforeach()
  set(${_var} "${_match}" PARENT_SCOPE)
endfunction()

function(GetUMWindowsSDKIncludeDir _var)
  get_windowssdk_include_dirs("${WINDOWSSDK_LATEST_DIR}" _include_dirs)
  set(_match)
  foreach(_dir IN LISTS _include_dirs)
    if(_dir MATCHES "[\\/]um([\\/]|$)")
      set(_match "${_dir}")
      break()
    endif()
  endforeach()
  set(${_var} "${_match}" PARENT_SCOPE)
endfunction()
