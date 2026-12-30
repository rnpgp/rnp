#!/bin/bash
#
# Copyright (c) 2026 [Ribose Inc](https://www.ribose.com).
# All rights reserved.
# This file is a part of rnp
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

# Run the CLI test suite against rnp, rnpkeys and rnpsop installed on PATH
# (or specified through the usual RNP_TESTS_*_PATH environment variables).
#
# Examples:
#   ci/tests/installed-cli-tests.sh -v Misc
#   ci/tests/installed-cli-tests.sh -v Misc.test_encryption_unicode

set -o errexit -o pipefail -o nounset

DIR0="$( cd "$( dirname "$0" )" && pwd )"
RNP_ROOT="$( cd "$DIR0"/../.. && pwd )"

find_tool() {
    local variable="$1" tool="$2"
    if [[ -z "${!variable:-}" ]]; then
        local path
        path="$(command -v "$tool" || true)"
        if [[ -z "$path" ]]; then
            echo "$tool was not found on PATH; build or install rnp first" >&2
            exit 1
        fi
        printf -v "$variable" '%s' "$path"
    fi
    export "${variable?}"
}

find_tool RNP_TESTS_RNP_PATH rnp
find_tool RNP_TESTS_RNPKEYS_PATH rnpkeys
find_tool RNP_TESTS_RNPSOP_PATH rnpsop

exec python3 "$RNP_ROOT/src/tests/cli_tests.py" "$@"
