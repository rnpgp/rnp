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

#include "config.h"
#include <algorithm>
#include <exception>
#include <string.h>
#include <system_error>
#include "stream-pipeline.h"
#include "logging.h"

namespace rnp {

bool
pipeline_source_eligible(const pgp_source_t &src)
{
    if (!src.knownsize || src.error_) {
        return false;
    }
    if ((src.type != PGP_STREAM_FILE) && (src.type != PGP_STREAM_STDIN)) {
        return false;
    }
    return src.size >= STREAM_PIPELINE_MIN_INPUT_SIZE;
}

bool
pipeline_dest_eligible(const pgp_dest_t &dst)
{
    if (!dst.write) {
        return false;
    }
    return (dst.type == PGP_STREAM_FILE) || (dst.type == PGP_STREAM_STDOUT);
}

PipelineSource::PipelineSource(pgp_source_t &base)
    : base_(base), buffers_(STREAM_PIPELINE_BUFFER_COUNT * STREAM_PIPELINE_BUFFER_SIZE),
      sizes_(STREAM_PIPELINE_BUFFER_COUNT, 0)
{
}

PipelineSource::~PipelineSource()
{
    close();
}

std::unique_ptr<PipelineSource>
PipelineSource::create(pgp_source_t &base)
{
    try {
        std::unique_ptr<PipelineSource> res(new PipelineSource(base));
        if (!res->init() || !res->start()) {
            return nullptr;
        }
        return res;
    } catch (const std::exception &e) {
        RNP_LOG("failed to create prefetch source: %s", e.what());
        return nullptr;
    }
}

bool
PipelineSource::init()
{
    if (!init_src_common(&src_, 0)) {
        return false;
    }
    src_.type = base_.type;
    src_.size = base_.size;
    src_.knownsize = base_.knownsize;
    src_.raw_read = read_cb;
    src_.raw_close = close_cb;
    src_.param = this;
    return true;
}

bool
PipelineSource::start()
{
    try {
        worker_ = std::thread(&PipelineSource::worker, this);
        return true;
    } catch (const std::system_error &) {
        /* Threads are unavailable (for example in a build without thread
         * support): the caller keeps the single-threaded path. */
        return false;
    } catch (const std::exception &e) {
        RNP_LOG("failed to start prefetch thread: %s", e.what());
        return false;
    }
}

void
PipelineSource::stop()
{
    {
        std::lock_guard<std::mutex> lock(mtx_);
        stop_ = true;
    }
    not_empty_.notify_all();
    not_full_.notify_all();
    if (worker_.joinable()) {
        worker_.join();
    }
}

void
PipelineSource::close()
{
    if (closed_) {
        return;
    }
    closed_ = true;
    stop();
    src_.close();
}

void
PipelineSource::worker()
{
    try {
        for (;;) {
            size_t slot = 0;
            {
                std::unique_lock<std::mutex> lock(mtx_);
                not_full_.wait(
                  lock, [this] { return stop_ || (count_ < STREAM_PIPELINE_BUFFER_COUNT); });
                if (stop_) {
                    break;
                }
                slot = tail_;
            }

            size_t     got = 0;
            const bool ok = base_.read(buffers_.data() + slot * STREAM_PIPELINE_BUFFER_SIZE,
                                       STREAM_PIPELINE_BUFFER_SIZE,
                                       &got);

            std::unique_lock<std::mutex> lock(mtx_);
            if (stop_) {
                break;
            }
            if (!ok) {
                failed_ = true;
                not_empty_.notify_all();
                break;
            }
            if (!got) {
                eof_ = true;
                not_empty_.notify_all();
                break;
            }
            sizes_[slot] = got;
            tail_ = (tail_ + 1) % STREAM_PIPELINE_BUFFER_COUNT;
            count_++;
            not_empty_.notify_one();
        }
    } catch (const std::exception &e) {
        RNP_LOG("prefetch failed: %s", e.what());
        std::lock_guard<std::mutex> lock(mtx_);
        failed_ = true;
        not_empty_.notify_all();
        not_full_.notify_all();
    } catch (...) {
        std::lock_guard<std::mutex> lock(mtx_);
        failed_ = true;
        not_empty_.notify_all();
        not_full_.notify_all();
    }
}

bool
PipelineSource::read(void *buf, size_t len, size_t *readres)
{
    if (!len) {
        *readres = 0;
        return true;
    }

    std::unique_lock<std::mutex> lock(mtx_);
    for (;;) {
        if (cur_pos_ < cur_len_) {
            const size_t n = std::min(len, cur_len_ - cur_pos_);
            memcpy(buf, buffers_.data() + head_ * STREAM_PIPELINE_BUFFER_SIZE + cur_pos_, n);
            cur_pos_ += n;
            if (cur_pos_ == cur_len_) {
                cur_pos_ = 0;
                cur_len_ = 0;
                head_ = (head_ + 1) % STREAM_PIPELINE_BUFFER_COUNT;
                count_--;
                not_full_.notify_all();
            }
            *readres = n;
            return true;
        }
        if (count_ > 0) {
            cur_len_ = sizes_[head_];
            cur_pos_ = 0;
            continue;
        }
        if (failed_) {
            return false;
        }
        if (eof_ || stop_) {
            *readres = 0;
            return true;
        }
        not_empty_.wait(lock);
    }
}

bool
PipelineSource::read_cb(pgp_source_t *src, void *buf, size_t len, size_t *readres)
{
    auto *self = static_cast<PipelineSource *>(src->param);
    if (!self) {
        return false;
    }
    return self->read(buf, len, readres);
}

void
PipelineSource::close_cb(pgp_source_t *src)
{
    auto *self = static_cast<PipelineSource *>(src->param);
    if (self) {
        self->stop();
    }
    src->param = nullptr;
}

PipelineDest::PipelineDest(pgp_dest_t &base)
    : base_(base), buffers_(STREAM_PIPELINE_BUFFER_COUNT * STREAM_PIPELINE_BUFFER_SIZE),
      sizes_(STREAM_PIPELINE_BUFFER_COUNT, 0)
{
}

PipelineDest::~PipelineDest()
{
    cancel();
    if (dst_.param == this) {
        dst_close(&dst_, true);
    }
}

std::unique_ptr<PipelineDest>
PipelineDest::create(pgp_dest_t &base)
{
    try {
        std::unique_ptr<PipelineDest> res(new PipelineDest(base));
        if (!res->init() || !res->start()) {
            return nullptr;
        }
        return res;
    } catch (const std::exception &e) {
        RNP_LOG("failed to create output pipeline: %s", e.what());
        return nullptr;
    }
}

bool
PipelineDest::init()
{
    if (!init_dst_common(&dst_, 0)) {
        return false;
    }
    dst_.type = base_.type;
    dst_.write = write_cb;
    dst_.finish = finish_cb;
    dst_.close = close_cb;
    dst_.param = this;
    return true;
}

bool
PipelineDest::start()
{
    try {
        worker_ = std::thread(&PipelineDest::worker, this);
        return true;
    } catch (const std::system_error &) {
        /* Threads are unavailable (for example in a build without thread
         * support): the caller keeps the single-threaded path. */
        return false;
    } catch (const std::exception &e) {
        RNP_LOG("failed to start output thread: %s", e.what());
        return false;
    }
}

void
PipelineDest::worker()
{
    try {
        for (;;) {
            size_t slot = 0;
            size_t size = 0;
            {
                std::unique_lock<std::mutex> lock(mtx_);
                not_empty_.wait(lock, [this] { return cancel_ || (count_ > 0) || drain_; });
                if (cancel_) {
                    return;
                }
                if (!count_) {
                    if (drain_) {
                        return;
                    }
                    continue;
                }
                slot = head_;
                size = sizes_[slot];
            }

            dst_write(&base_, buffers_.data() + slot * STREAM_PIPELINE_BUFFER_SIZE, size);

            std::unique_lock<std::mutex> lock(mtx_);
            if (base_.werr) {
                error_ = base_.werr;
                failed_ = true;
            }
            head_ = (head_ + 1) % STREAM_PIPELINE_BUFFER_COUNT;
            count_--;
            not_full_.notify_all();
            if (failed_) {
                not_empty_.notify_all();
                return;
            }
        }
    } catch (const std::exception &e) {
        RNP_LOG("output pipeline failed: %s", e.what());
        std::lock_guard<std::mutex> lock(mtx_);
        error_ = RNP_ERROR_WRITE;
        failed_ = true;
        not_full_.notify_all();
        not_empty_.notify_all();
        return;
    } catch (...) {
        std::lock_guard<std::mutex> lock(mtx_);
        error_ = RNP_ERROR_WRITE;
        failed_ = true;
        not_full_.notify_all();
        not_empty_.notify_all();
        return;
    }
}

rnp_result_t
PipelineDest::write(const void *buf, size_t len)
{
    const uint8_t *data = static_cast<const uint8_t *>(buf);
    size_t         left = len;
    while (left > 0) {
        const size_t chunk = std::min(left, static_cast<size_t>(STREAM_PIPELINE_BUFFER_SIZE));
        std::unique_lock<std::mutex> lock(mtx_);
        not_full_.wait(lock, [this] {
            return cancel_ || failed_ || (count_ < STREAM_PIPELINE_BUFFER_COUNT);
        });
        if (failed_) {
            return error_ ? error_ : RNP_ERROR_WRITE;
        }
        if (cancel_) {
            return RNP_ERROR_WRITE;
        }
        const size_t slot = tail_;
        memcpy(buffers_.data() + slot * STREAM_PIPELINE_BUFFER_SIZE, data, chunk);
        sizes_[slot] = chunk;
        tail_ = (tail_ + 1) % STREAM_PIPELINE_BUFFER_COUNT;
        count_++;
        data += chunk;
        left -= chunk;
        not_empty_.notify_one();
    }
    return RNP_SUCCESS;
}

rnp_result_t
PipelineDest::write_cb(pgp_dest_t *dst, const void *buf, size_t len)
{
    auto *self = static_cast<PipelineDest *>(dst->param);
    if (!self) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    return self->write(buf, len);
}

rnp_result_t
PipelineDest::finish_cb(pgp_dest_t *dst)
{
    auto *self = static_cast<PipelineDest *>(dst->param);
    if (!self) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    return self->finish();
}

void
PipelineDest::close_cb(pgp_dest_t *dst, bool discard)
{
    auto *self = static_cast<PipelineDest *>(dst->param);
    if (!self) {
        return;
    }
    if (discard) {
        self->cancel();
    } else {
        self->finish();
    }
    dst->param = nullptr;
}

rnp_result_t
PipelineDest::finish()
{
    if (finalized_) {
        return result_;
    }

    /* Move data still cached by the wrapper into the ring before draining. */
    dst_flush(&dst_);
    rnp_result_t res = dst_.werr;
    if (!res) {
        {
            std::lock_guard<std::mutex> lock(mtx_);
            drain_ = true;
        }
        not_empty_.notify_all();
        if (worker_.joinable()) {
            worker_.join();
        }
        {
            std::lock_guard<std::mutex> lock(mtx_);
            if (failed_ && !res) {
                res = error_ ? error_ : RNP_ERROR_WRITE;
            }
        }
        if (res && !dst_.werr) {
            dst_.werr = res;
        }
    } else {
        cancel();
    }

    result_ = res;
    finalized_ = true;
    return res;
}

void
PipelineDest::cancel()
{
    if (finalized_) {
        return;
    }
    {
        std::lock_guard<std::mutex> lock(mtx_);
        cancel_ = true;
    }
    not_empty_.notify_all();
    not_full_.notify_all();
    if (worker_.joinable()) {
        worker_.join();
    }
    finalized_ = true;
}

} // namespace rnp
