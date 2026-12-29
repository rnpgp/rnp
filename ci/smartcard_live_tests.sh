#!/usr/bin/env bash
# ci/smartcard_live_tests.sh
#
# Runs the named OpenPGP card live gtests through ctest on a provisioned
# card and fails when a selected test is skipped: GTEST_SKIP() means the
# card, stub key or an environment variable was missing, which must not
# pass as a green hardware-in-the-loop run.
#
# Usage: ci/smartcard_live_tests.sh <test-name>...
#   <test-name> is a gtest name without the rnp_tests. ctest prefix, for
#   example test_ffi_smartcard_live. RNP_BUILD_DIR overrides build/.
set -euo pipefail

if [[ $# -lt 1 ]]; then
    echo "usage: $0 <test-name>..." >&2
    exit 2
fi
build_dir="${RNP_BUILD_DIR:-build}"

mkdir -p "$build_dir/Testing/Temporary"
if [[ -f cmake/CTestCostData.txt ]]; then
    cp cmake/CTestCostData.txt "$build_dir/Testing/Temporary/"
fi

for test in "$@"; do
    pattern="^rnp_tests[.]${test}\$"
    status=0
    output="$(ctest --test-dir "$build_dir" --output-on-failure -V \
        -R "$pattern" 2>&1)" || status=$?
    printf '%s\n' "$output"
    if [[ $status -ne 0 ]]; then
        exit "$status"
    fi
    if [[ "$output" != *"[ RUN      ] rnp_tests.${test}"* ]]; then
        echo "::error::${test} did not run; every live test must run" >&2
        exit 1
    fi
    if [[ "$output" == *'[  SKIPPED ]'* ]]; then
        echo "::error::${test} was skipped; every live test must run" >&2
        exit 1
    fi
done
