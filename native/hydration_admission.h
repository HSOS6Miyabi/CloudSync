#pragma once
#include <atomic>
#include <cstdint>

// One atomic observation for a new callback. Pause and teardown are
// independent bits; clearing pause can never re-open an active teardown.
// No waiting and no cancellation of an already admitted callback.
class HydrationAdmission {
    static constexpr uint32_t pause_bit=1;
    static constexpr uint32_t close_bit=2;
    std::atomic<uint32_t> state_{0};
public:
    void set_pause_reject(bool reject) noexcept {
        if(reject) state_.fetch_or(pause_bit,std::memory_order_acq_rel);
        else state_.fetch_and(~pause_bit,std::memory_order_acq_rel);
    }
    void begin_close() noexcept {
        state_.fetch_or(close_bit,std::memory_order_acq_rel);
    }
    // Only a failed explicit (non-terminal) disconnect may restore normal
    // admission, retaining the exact currently configured pause bit.
    // A terminal owner must never reopen this context.
    void failed_close(bool terminal) noexcept {
        if(!terminal) state_.fetch_and(~close_bit,std::memory_order_acq_rel);
    }
    bool reject_new() const noexcept {
        return state_.load(std::memory_order_acquire)!=0;
    }
};