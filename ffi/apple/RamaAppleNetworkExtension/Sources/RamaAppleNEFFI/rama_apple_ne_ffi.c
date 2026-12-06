#include "rama_apple_ne_ffi.h"
#include <bsm/libbsm.h>
#include <mach/message.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

struct RamaWriterBudgetAtomic {
    _Atomic uint64_t value;
};

RamaWriterBudgetAtomic* rama_writer_budget_atomic_new(uint64_t initial_value) {
    RamaWriterBudgetAtomic* atomic = malloc(sizeof(*atomic));
    if (atomic == NULL) {
        return NULL;
    }
    atomic_init(&atomic->value, initial_value);
    return atomic;
}

void rama_writer_budget_atomic_free(RamaWriterBudgetAtomic* atomic) {
    free(atomic);
}

uint64_t rama_writer_budget_atomic_load(const RamaWriterBudgetAtomic* atomic) {
    return atomic_load_explicit(&atomic->value, memory_order_acquire);
}

bool rama_writer_budget_atomic_compare_exchange(
    RamaWriterBudgetAtomic* atomic,
    uint64_t* expected,
    uint64_t desired
) {
    return atomic_compare_exchange_strong_explicit(
        &atomic->value,
        expected,
        desired,
        memory_order_acq_rel,
        memory_order_acquire
    );
}

uint64_t rama_writer_budget_atomic_load_seq_cst(const RamaWriterBudgetAtomic* atomic) {
    return atomic_load_explicit(&atomic->value, memory_order_seq_cst);
}

bool rama_writer_budget_atomic_compare_exchange_seq_cst(
    RamaWriterBudgetAtomic* atomic,
    uint64_t* expected,
    uint64_t desired
) {
    return atomic_compare_exchange_strong_explicit(
        &atomic->value,
        expected,
        desired,
        memory_order_seq_cst,
        memory_order_seq_cst
    );
}

bool rama_writer_budget_atomic_is_lock_free(const RamaWriterBudgetAtomic* atomic) {
    return atomic_is_lock_free(&atomic->value);
}

uint64_t rama_writer_budget_atomic_fetch_add_relaxed(
    RamaWriterBudgetAtomic* atomic,
    uint64_t value
) {
    return atomic_fetch_add_explicit(&atomic->value, value, memory_order_relaxed);
}

bool rama_udp_idle_activity_record(
    RamaWriterBudgetAtomic* atomic,
    uint64_t uptime_ns,
    bool mark_open
) {
    const uint64_t opened = RAMA_UDP_IDLE_ACTIVITY_OPENED;
    const uint64_t closed = RAMA_UDP_IDLE_ACTIVITY_CLOSED;
    const uint64_t time_mask = opened - 1;
    const uint64_t now = uptime_ns < time_mask ? uptime_ns : time_mask;
    uint64_t current = atomic_load_explicit(&atomic->value, memory_order_relaxed);
    while ((current & closed) == 0) {
        const uint64_t last = current & time_mask;
        const uint64_t time = now > last ? now : last;
        const uint64_t flags = (current & opened) | (mark_open ? opened : 0);
        const uint64_t next = flags | time;
        if (next == current || atomic_compare_exchange_weak_explicit(
            &atomic->value, &current, next, memory_order_acq_rel, memory_order_relaxed
        )) {
            return true;
        }
    }
    return false;
}

void rama_udp_idle_activity_record_now(RamaWriterBudgetAtomic* atomic) {
    // The same sleep-excluding uptime clock as DispatchTime, in nanoseconds.
    const uint64_t opened = RAMA_UDP_IDLE_ACTIVITY_OPENED;
    const uint64_t closed = RAMA_UDP_IDLE_ACTIVITY_CLOSED;
    const uint64_t sampled = clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
    const uint64_t now = sampled < opened ? sampled : opened - 1;
    const uint64_t state = atomic_load_explicit(&atomic->value, memory_order_relaxed);
    const uint64_t value = now | (state & opened);
    // Closed sorts above all timestamps. Apple arm64 lowers this to an atomic max.
    const uint64_t prior = __c11_atomic_fetch_max(&atomic->value, value, memory_order_release);
    if ((state & opened) == 0 && (prior & (opened | closed)) == opened) {
        // The flow opened after the load. Compare again with the opened bit set.
        __c11_atomic_fetch_max(&atomic->value, now | opened, memory_order_release);
    }
}

int32_t rama_apple_audit_token_to_pid(const uint8_t* bytes, size_t len) {
    if (bytes == NULL || len != sizeof(audit_token_t)) {
        return -1;
    }

    audit_token_t token;
    memcpy(&token, bytes, sizeof(token));
    return (int32_t)audit_token_to_pid(token);
}
