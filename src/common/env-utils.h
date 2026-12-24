/*
 * Copyright (c) 2026 [Ribose Inc](https://www.ribose.com).
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without modification,
 * are permitted provided that the following conditions are met:
 *
 * 1.  Redistributions of source code must retain the above copyright notice,
 *     this list of conditions and the following disclaimer.
 *
 * 2.  Redistributions in binary form must reproduce the above copyright notice,
 *     this list of conditions and the following disclaimer in the documentation
 *     and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
 * WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
 * DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
 * SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
 * CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
 * OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF
 * THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

/**
 *  @file
 *  @brief Environment variable access.
 */

#ifndef RNP_ENV_UTILS_H_
#define RNP_ENV_UTILS_H_

#include <string>

namespace rnp {

/**
 * @brief Look up an environment variable, returning its value as UTF-8.
 *
 * On Windows the ANSI getenv() returns the value recoded into the active
 * code page, which loses information for any name or value outside it.
 * The wide-character environment is used there instead and the result is
 * converted to UTF-8.
 *
 * The value is copied into a caller-owned string, so it remains valid even
 * if the environment is modified later. getenv() is not required to be
 * thread-safe: a concurrent setenv(), unsetenv() or putenv() call may
 * invalidate or overwrite the string a bare getenv() returned (issue
 * #2152).
 *
 * @param name  variable name, must not be NULL
 * @param value receives the variable value (possibly empty) when the
 *              variable is present; left untouched when it is not
 * @return true if the variable is present in the environment
 */
bool getenv_utf8(const char *name, std::string &value);

} // namespace rnp

#endif
