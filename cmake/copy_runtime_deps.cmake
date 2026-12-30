# Copy runtime DLLs produced by $<TARGET_RUNTIME_DLLS:...> next to a target.
#
# Usage:
#   cmake -DRNP_RUNTIME_DLLS=<dll>|<dll>|... -DRNP_DEST=<directory>
#         -P cmake/copy_runtime_deps.cmake
#
# The list is passed joined with '|' so that a generator expression expanding
# to nothing is handled gracefully (there is simply nothing to copy).

if(NOT DEFINED RNP_DEST OR RNP_DEST STREQUAL "")
  message(FATAL_ERROR "RNP_DEST is not set")
endif()

if(NOT DEFINED RNP_RUNTIME_DLLS OR RNP_RUNTIME_DLLS STREQUAL "")
  return()
endif()

file(MAKE_DIRECTORY "${RNP_DEST}")
string(REPLACE "|" ";" dlls "${RNP_RUNTIME_DLLS}")
foreach(dll IN LISTS dlls)
  if(dll STREQUAL "")
    continue()
  endif()
  execute_process(
    COMMAND "${CMAKE_COMMAND}" -E copy_if_different "${dll}" "${RNP_DEST}"
    RESULT_VARIABLE result)
  if(NOT result EQUAL 0)
    message(FATAL_ERROR "Failed to copy runtime dependency: ${dll}")
  endif()
endforeach()
