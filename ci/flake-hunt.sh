#!/usr/bin/env bash
# ci/flake-hunt.sh
#
# Repeat one CTest test many times and record every iteration, so an
# intermittent failure can be reproduced and its complete output captured
# (#2274). The test output of a passing iteration is a couple of lines, so
# all iterations are kept; the first failing one is additionally copied to
# first-failure.log and echoed to the job log, which avoids downloading an
# artifact just to read the error.
#
# The script must be invoked from the root of the repository, since CTest is
# pointed at the build directory next to it.
#
# Usage:
#   ci/flake-hunt.sh <iterations> <ctest-regex> [additional ctest options]
#
# Example:
#   ci/flake-hunt.sh 200 'cli_tests-Encryption' -C Release
#
# The exit status is non-zero when at least one iteration failed.

set -euo pipefail

if [ "$#" -lt 2 ]; then
    echo "Usage: $0 <iterations> <ctest-regex> [additional ctest options]" >&2
    exit 2
fi

iterations="$1"
regex="$2"
shift 2

outdir='flake-hunt'
summary="$outdir/summary.txt"
first_failure="$outdir/first-failure.log"

mkdir -p "$outdir"
: > "$summary"

failures=0
printf 'Repeating the tests matching "%s" %s times\n' "$regex" "$iterations"

iteration=0
while [ "$iteration" -lt "$iterations" ]; do
    iteration=$((iteration + 1))
    log="$outdir/run-$iteration.log"
    started="$SECONDS"
    # --no-tests=error keeps a misspelled regex from silently hunting nothing.
    if ctest --test-dir build --no-tests=error "$@" -R "$regex" --output-on-failure > "$log" 2>&1; then
        verdict='pass'
    else
        verdict='FAIL'
        failures=$((failures + 1))
        # Keep the first failure apart: it is the one worth reading, and the
        # artifact must not depend on which iteration happened to fail.
        if [ "$failures" -eq 1 ]; then
            cp "$log" "$first_failure"
        fi
    fi
    printf 'iteration %s: %s (%ss)\n' "$iteration" "$verdict" "$((SECONDS - started))"
    printf 'iteration %s: %s\n' "$iteration" "$verdict" >> "$summary"
done

printf '%s of %s iterations failed\n' "$failures" "$iterations" | tee -a "$summary"

if [ "$failures" -ne 0 ]; then
    printf '\n===== first failure: %s =====\n' "$first_failure"
    cat "$first_failure"
    exit 1
fi
