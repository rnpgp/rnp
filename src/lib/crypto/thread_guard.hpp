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
 * DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
 * SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
 * CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
 * OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
 * OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

#ifndef RNP_THREAD_GUARD_HPP_
#define RNP_THREAD_GUARD_HPP_

#include <system_error>
#include <thread>

namespace rnp {

/* Joins a std::thread on destruction, or on an explicit join(), if it is still
 * joinable. This keeps a joinable worker from reaching the std::thread
 * destructor during stack unwinding, where it would call std::terminate().
 * A join failure is swallowed; the thread is detached as a last resort so the
 * std::thread destructor does not terminate either. */
class ThreadJoinGuard {
    std::thread &thread_;

  public:
    explicit ThreadJoinGuard(std::thread &thread) : thread_(thread)
    {
    }
    ThreadJoinGuard(const ThreadJoinGuard &) = delete;
    ThreadJoinGuard &operator=(const ThreadJoinGuard &) = delete;
    ~ThreadJoinGuard()
    {
        join();
    }

    void
    join() noexcept
    {
        if (!thread_.joinable()) {
            return;
        }
        try {
            thread_.join();
        } catch (const std::system_error &) {
            try {
                thread_.detach();
            } catch (const std::system_error &) {
            }
        }
    }
};

} // namespace rnp

#endif
