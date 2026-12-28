/* SPDX-License-Identifier: GPL-3.0-or-later */
#pragma once
#include "crypto/aead.hpp"
#include <cstdlib>
#include <pthread.h>
namespace ss::relay::mt {
inline pthread_mutex_t adapter_mutex = PTHREAD_MUTEX_INITIALIZER;
// A synchronous adapter call owns the shared lock from its first
// filter callback until return, including every subsequent callback.
// Calls operating solely on worker-owned streams never take the lock.
struct AdapterGuard;
inline thread_local AdapterGuard *active_call = nullptr;
struct AdapterGuard {
    bool held = false;
    AdapterGuard() {
        if (active_call) std::abort();
        active_call = this;
    }
    static void acquire() noexcept {
        if (!active_call) std::abort();
        if (active_call->held) return;
        if (pthread_mutex_lock(&adapter_mutex)) std::abort();
        active_call->held = true;
    }
    ~AdapterGuard() {
        active_call = nullptr;
        if (held && pthread_mutex_unlock(&adapter_mutex)) std::abort();
    }
};
using Filter = ss::crypto::ReplayFilter;
using Bytes = std::span<const std::uint8_t>;
inline Filter shared_filter() noexcept {
    return {
        [](void *, Bytes bytes) noexcept {
            AdapterGuard::acquire();
            return Filter::ppbloom().check(bytes);
        },
        [](void *, Bytes bytes) noexcept {
            AdapterGuard::acquire();
            Filter::ppbloom().add(bytes);
        },
        nullptr
    };
}
}
