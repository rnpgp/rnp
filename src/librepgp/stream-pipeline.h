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

#ifndef STREAM_PIPELINE_H_
#define STREAM_PIPELINE_H_

#include <condition_variable>
#include <memory>
#include <mutex>
#include <stddef.h>
#include <thread>
#include <vector>
#include "stream-common.h"

/* Bounded multi-stage streaming pipeline helpers.
 *
 * The streaming reader and writer spend part of their time waiting for file or
 * stream I/O. PipelineSource prefetches from an underlying source on a worker
 * thread and PipelineDest queues writes to an underlying destination on a
 * worker thread; each stage uses a small bounded ring of fixed-size buffers,
 * so the crypto stage keeps working while the I/O stage is blocked and the
 * extra memory stays bounded.
 *
 * Each stage holds STREAM_PIPELINE_BUFFER_COUNT buffers of
 * STREAM_PIPELINE_BUFFER_SIZE bytes (the default streaming buffer size,
 * 32 KiB), i.e. 128 KiB per stage. The pipeline is used for file-backed
 * sources whose known size is at least STREAM_PIPELINE_MIN_INPUT_SIZE (4 MiB)
 * and for file or stdout destinations. Smaller inputs, memory and callback
 * sources/destinations keep the single-threaded path. If a worker thread
 * cannot be started (a build without thread support, or resource exhaustion)
 * create() returns nullptr and the caller falls back to the single-threaded
 * path.
 *
 * An error on any stage stops the other stages and queued data is dropped on
 * cancellation. finish() and cancel() join the worker threads; failures are
 * reported through the same destination error code as the single-threaded
 * path.
 */
namespace rnp {

enum : size_t {
    STREAM_PIPELINE_BUFFER_SIZE = PGP_INPUT_CACHE_SIZE,
    STREAM_PIPELINE_BUFFER_COUNT = 4,
    STREAM_PIPELINE_MIN_INPUT_SIZE = 4 * 1024 * 1024
};

/* Return true when the streaming pipeline should be used for this source:
 * only sized file/stream inputs above the threshold are pipelined. */
bool pipeline_source_eligible(const pgp_source_t &src);

/* Return true when the destination side should run on a worker thread: only
 * file and stdout destinations block on I/O, and other destinations (in
 * particular memory destinations and user callbacks) keep running on the
 * calling thread. */
bool pipeline_dest_eligible(const pgp_dest_t &dst);

/* Wraps a borrowed source with a prefetch worker thread. Reads from src()
 * return the data of the underlying source; the worker owns all accesses to
 * the underlying source until stop()/close() joins it. */
class PipelineSource {
  public:
    /* Returns nullptr if the thread could not be started; the caller then
     * continues with the original source. */
    static std::unique_ptr<PipelineSource> create(pgp_source_t &base);
    ~PipelineSource();

    PipelineSource(const PipelineSource &) = delete;
    PipelineSource &operator=(const PipelineSource &) = delete;

    pgp_source_t &
    src() noexcept
    {
        return src_;
    }

    /* Stop prefetching and join the worker thread. Idempotent. */
    void stop();

    /* Stop the worker and close the wrapper source handle. Idempotent. */
    void close();

  private:
    explicit PipelineSource(pgp_source_t &base);
    bool        init();
    bool        start();
    void        worker();
    bool        read(void *buf, size_t len, size_t *readres);
    static bool read_cb(pgp_source_t *src, void *buf, size_t len, size_t *readres);
    static void close_cb(pgp_source_t *src);

    pgp_source_t  src_{};
    pgp_source_t &base_;
    bool          closed_ = false;

    std::mutex              mtx_;
    std::condition_variable not_empty_;
    std::condition_variable not_full_;
    std::vector<uint8_t>    buffers_;
    std::vector<size_t>     sizes_;
    size_t                  head_ = 0;
    size_t                  tail_ = 0;
    size_t                  count_ = 0;
    size_t                  cur_pos_ = 0;
    size_t                  cur_len_ = 0;
    bool                    stop_ = false;
    bool                    failed_ = false;
    bool                    eof_ = false;
    std::thread             worker_;
};

/* Wraps a borrowed destination with a writer worker thread. Data written to
 * dst() is queued in a bounded ring and written to the underlying destination
 * by the worker; the underlying destination is only accessed by the worker
 * until finish()/cancel() joins it. */
class PipelineDest {
  public:
    /* Returns nullptr if the thread could not be started; the caller then
     * continues with the original destination. */
    static std::unique_ptr<PipelineDest> create(pgp_dest_t &base);
    ~PipelineDest();

    PipelineDest(const PipelineDest &) = delete;
    PipelineDest &operator=(const PipelineDest &) = delete;

    pgp_dest_t &
    dst() noexcept
    {
        return dst_;
    }

    /* Flush cached data, drain the queued buffers and join the worker.
     * Returns the first error reported by the underlying destination. */
    rnp_result_t finish();

    /* Discard queued data, stop the worker and join it. Idempotent. */
    void cancel();

  private:
    explicit PipelineDest(pgp_dest_t &base);
    bool                init();
    bool                start();
    void                worker();
    rnp_result_t        write(const void *buf, size_t len);
    static rnp_result_t write_cb(pgp_dest_t *dst, const void *buf, size_t len);
    static rnp_result_t finish_cb(pgp_dest_t *dst);
    static void         close_cb(pgp_dest_t *dst, bool discard);

    pgp_dest_t   dst_{};
    pgp_dest_t & base_;
    bool         finalized_ = false;
    rnp_result_t result_ = RNP_SUCCESS;

    std::mutex              mtx_;
    std::condition_variable not_empty_;
    std::condition_variable not_full_;
    std::vector<uint8_t>    buffers_;
    std::vector<size_t>     sizes_;
    size_t                  head_ = 0;
    size_t                  tail_ = 0;
    size_t                  count_ = 0;
    bool                    drain_ = false;
    bool                    cancel_ = false;
    bool                    failed_ = false;
    rnp_result_t            error_ = RNP_SUCCESS;
    std::thread             worker_;
};

} // namespace rnp

#endif
