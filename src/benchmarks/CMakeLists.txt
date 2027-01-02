# rnp-bench: benchmark harness over the librnp FFI (issue #510).
#
# Not built by default. Enable with -DBUILD_BENCHMARKS=ON. google/benchmark
# is fetched the same way googletest is for the tests; nothing here installs.

set(BENCHMARK_ENABLE_TESTING OFF CACHE BOOL "" FORCE)
set(BENCHMARK_ENABLE_GTEST_TESTS OFF CACHE BOOL "" FORCE)
set(BENCHMARK_ENABLE_INSTALL OFF CACHE BOOL "" FORCE)
set(BENCHMARK_ENABLE_DOCS OFF CACHE BOOL "" FORCE)
set(BENCHMARK_ENABLE_WERROR OFF CACHE BOOL "" FORCE)

FetchContent_Declare(benchmark
  GIT_REPOSITORY  https://github.com/google/benchmark.git
  GIT_TAG         v1.9.5
)
FetchContent_MakeAvailable(benchmark)

add_executable(rnp-bench
  bench-main.cpp
  bench-utils.cpp
  bench-keygen.cpp
  bench-sig.cpp
  bench-enc.cpp
  bench-armor.cpp
  bench-keyring.cpp
  bench-s2k.cpp
)

target_link_libraries(rnp-bench
  PRIVATE
    librnp-static
    benchmark::benchmark
)

target_include_directories(rnp-bench
  PRIVATE
    "${PROJECT_SOURCE_DIR}/src"
)

target_compile_definitions(rnp-bench
  PRIVATE
    RNP_STATIC
    RNP_BENCH_DATA_DIR="${CMAKE_CURRENT_BINARY_DIR}/bench-data"
)
