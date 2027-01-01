#pragma once
// One coordinator thread for all picker controllers in this process. The query
// and settings owners initialize and release their own MTA apartment. Transactions
// retain their typed state and leases while yielding to other children. No
// coroutine frame, process handle or outstanding operation is released merely
// because a controller closed, timed out, or lost its last UI reference.
#include "managed_picker_inheritance_window.h"
#include <array>
#include <chrono>
#include <condition_variable>
#include <coroutine>
#include <exception>
#include <mutex>
#include <optional>
#include <thread>
#include <utility>

namespace managed_workspace_picker::schedule {

// A nested, single-consumer task. The parent owns the child frame through
// await_resume, including result extraction and exception propagation.
template<class T>
class Task {
public:
    struct promise_type;
    using Handle = std::coroutine_handle<promise_type>;
    struct promise_type {
        std::optional<T> value;
        std::exception_ptr error;
        std::coroutine_handle<> caller;
        Task get_return_object() noexcept { return Task(Handle::from_promise(*this)); }
        std::suspend_always initial_suspend() noexcept { return {}; }
        struct Return {
            bool await_ready() const noexcept { return false; }
            std::coroutine_handle<> await_suspend(Handle h) const noexcept {
                return h.promise().caller;
            }
            void await_resume() const noexcept {}
        };
        Return final_suspend() noexcept { return {}; }
        void return_value(T result) { value.emplace(std::move(result)); }
        void unhandled_exception() noexcept { error = std::current_exception(); }
    };
    explicit Task(Handle h) noexcept : frame_(h) {}
    Task(Task const&) = delete;
    Task& operator=(Task const&) = delete;
    Task(Task&& other) noexcept : frame_(std::exchange(other.frame_, {})) {}
    ~Task() { if (frame_) frame_.destroy(); }
    bool await_ready() const noexcept { return false; }
    std::coroutine_handle<> await_suspend(std::coroutine_handle<> caller) noexcept {
        frame_.promise().caller = caller;
        return frame_;
    }
    T await_resume() {
        auto& p = frame_.promise();
        if (p.error) std::rethrow_exception(p.error);
        return std::move(*p.value);
    }
private:
    Handle frame_;
};

// An unadmitted entry owns its suspended frame. Admission transfers it to the
// coordinator; natural return destroys it via final_suspend.
struct Entry {
    struct promise_type {
        Entry get_return_object() noexcept {
            return Entry{std::coroutine_handle<promise_type>::from_promise(*this)};
        }
        std::suspend_always initial_suspend() noexcept { return {}; }
        std::suspend_never final_suspend() noexcept { return {}; }
        void return_void() noexcept {}
        // Top-level owners catch and record transaction errors. There is
        // never an unqualified retry on an uncaught infrastructure failure.
        void unhandled_exception() noexcept {}
    };
    std::coroutine_handle<> frame;
    explicit Entry(std::coroutine_handle<> handle) noexcept : frame(handle) {}
    Entry(Entry const&) = delete;
    Entry& operator=(Entry const&) = delete;
    ~Entry() { if (frame) frame.destroy(); }
};

// A leaf yields only after releasing the inheritance gate. The coordinator
// resumes the leaf directly. Its caller chain stays suspended until return.
inline thread_local std::coroutine_handle<> continuation{};
struct NextTurn {
    bool await_ready() const noexcept { return false; }
    void await_suspend(std::coroutine_handle<> h) const noexcept { continuation = h; }
    void await_resume() const noexcept {}
};

class Coordinator {
    std::mutex mutex_;
    std::condition_variable changed_;
    std::array<std::coroutine_handle<>, 16> slots_{};
    bool stopping_{};
    std::thread owner_;
    bool empty() const noexcept {
        for (auto h : slots_) if (h) return false;
        return true;
    }
    void loop() {
        std::unique_lock lock(mutex_);
        for (;;) {
            changed_.wait(lock, [this] { return stopping_ || !empty(); });
            if (empty() && stopping_) return;
            for (auto& slot : slots_) {
                if (!slot) continue;
                auto h = slot;
                lock.unlock();
                // The slot stays occupied while unlocked: no new admission can
                // replace this transaction. A finished entry is already destroyed;
                // retain only the next suspended leaf, not the resumed handle.
                continuation = {};
                h.resume();
                lock.lock();
                slot = continuation;
            }
            if (!empty()) changed_.wait_for(lock, std::chrono::milliseconds(5));
        }
    }
public:
    Coordinator() : owner_([this] { loop(); }) {}
    // Process teardown stops new admissions and waits for admitted owners to
    // finish; closing an individual UI controller is not this lifetime boundary.
    ~Coordinator() {
        {
            std::lock_guard lock(mutex_);
            stopping_ = true;
        }
        changed_.notify_one();
        owner_.join();
    }
    bool admit(Entry entry) {
        std::lock_guard lock(mutex_);
        if (stopping_) return false;
        for (auto& slot : slots_) {
            if (slot) continue;
            slot = std::exchange(entry.frame, {});
            changed_.notify_one();
            return true;
        }
        return false;
    }
};
inline Coordinator& coordinator() {
    // Keep the inheritance mutex alive throughout coordinator teardown.
    (void)managed_picker_inheritance::process_window();
    static Coordinator owner;
    return owner;
}
} // namespace managed_workspace_picker::schedule
