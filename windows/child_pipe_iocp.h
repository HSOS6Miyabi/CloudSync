#pragma once
// Parent-side IOCP for an explicitly admitted child. No process launch,
// timeout policy or worker creation here. One coordinator at a time may
// drive the pump. A subsequent call may run on a different thread.
#include "binary_event_pipe.h"
#include <array>
#include <cstring>
#include <limits>
#include <utility>
#include <string_view>
#ifdef _MSC_VER
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "bcrypt.lib")
#endif

namespace child_pipe_iocp {
enum class Stream : unsigned { In, Out, Err };

struct Status {
    std::size_t bytes{};
    DWORD error{};
    bool eof{};
    bool done{true}; // unopened lanes are already done
};

class Pump final {
public:
    static constexpr std::size_t packet_capacity=8192;
private:
    struct Handle {
        HANDLE h{};
        Handle() = default;
        Handle(Handle const&) = delete;
        Handle& operator=(Handle const&) = delete;
        ~Handle() noexcept {
            const auto saved = ::GetLastError();
            close();
            ::SetLastError(saved);
        }
        void close() noexcept {
            if (h && h != INVALID_HANDLE_VALUE) ::CloseHandle(h);
            h = nullptr;
        }
    };
    struct Lane {
        Handle server;
        OVERLAPPED ov{};
        Status status;
        DWORD requested{};
        bool pending{};
        char buffer[packet_capacity]{};
        ~Lane() noexcept { ::SecureZeroMemory(buffer, sizeof buffer); }
    };
    Handle port_;
    std::array<Lane, 3> lanes_{};
    std::string_view input_;
    std::size_t offset_{};
    unsigned pending_{};
    bool started_{}, interactive_{}, cancelled_{};

    static constexpr unsigned index(Stream s) noexcept { return static_cast<unsigned>(s); }
    Lane& get(Stream s) noexcept { return lanes_[index(s)]; }
    static void fail(Lane& lane, DWORD error) noexcept {
        if (!lane.status.error) lane.status.error = error ? error : ERROR_GEN_FAILURE;
    }
    static void finish(Lane& lane, DWORD error) noexcept {
        if (error) fail(lane, error);
        lane.status.done = true;
        lane.status.eof = !error;
        lane.server.close();
        ::SecureZeroMemory(lane.buffer, sizeof lane.buffer);
    }
    void issue(Stream s) noexcept {
        auto& lane = get(s);
        if (lane.status.done || lane.pending) return;
        const bool writing = s == Stream::In;
        if (writing && offset_ == input_.size()) {
            input_ = {};
            offset_ = 0;
            if (!interactive_) finish(lane, ERROR_SUCCESS);
            return;
        }
        lane.ov = {};
        lane.requested = static_cast<DWORD>(sizeof lane.buffer);
        if (writing) {
            lane.requested = static_cast<DWORD>((std::min)(input_.size() - offset_, sizeof lane.buffer));
            std::memcpy(lane.buffer, input_.data() + offset_, lane.requested);
        }
        // No FILE_SKIP_COMPLETION_PORT_ON_SUCCESS. Even a synchronous
        // success is consumed only through its one completion packet.
        const BOOL submitted = writing
            ? ::WriteFile(lane.server.h, lane.buffer, lane.requested, nullptr, &lane.ov)
            : ::ReadFile(lane.server.h, lane.buffer, lane.requested, nullptr, &lane.ov);
        if (!submitted) {
            const DWORD error = ::GetLastError();
            if (error != ERROR_IO_PENDING) {
                finish(lane, !writing && error == ERROR_BROKEN_PIPE ? ERROR_SUCCESS : error);
                return;
            }
        }
        lane.pending = true;
        ++pending_;
    }

    template<class OnData>
    bool next(DWORD ms, OnData&& on_data) noexcept {
        DWORD count{};
        ULONG_PTR key{};
        OVERLAPPED* completed{};
        const BOOL ok = ::GetQueuedCompletionStatus(port_.h, &count, &key, &completed, ms);
        const DWORD error = ok ? ERROR_SUCCESS : ::GetLastError();
        if (!completed) {
            if (error != WAIT_TIMEOUT) {
                for (auto& lane : lanes_) if (lane.pending) fail(lane, error);
            }
            return false;
        }
        // The port is private and only receives one operation per lane.
        // Never retire an operation using a different OVERLAPPED pointer.
        if (key >= lanes_.size() || completed != &lanes_[key].ov || !lanes_[key].pending) {
            for (auto& item : lanes_) if (item.pending) fail(item, ERROR_INVALID_DATA);
            return false;
        }
        auto& lane = lanes_[key];
        const auto s = static_cast<Stream>(key);
        lane.pending = false;
        --pending_;
        if (cancelled_) {
            finish(lane, ERROR_OPERATION_ABORTED);
            return true;
        }
        if (!ok) {
            finish(lane, s != Stream::In && error == ERROR_BROKEN_PIPE ? ERROR_SUCCESS : error);
            return true;
        }
        if (!count && s != Stream::In) {
            // A zero-byte WriteFile can complete the peer's read without
            // closing the pipe. Only ERROR_BROKEN_PIPE proves read EOF.
            issue(s);
            return true;
        }
        if (!count || count > lane.requested) {
            finish(lane, ERROR_INVALID_DATA);
            return true;
        }
        if (lane.status.bytes > (std::numeric_limits<std::size_t>::max)() - count) {
            fail(lane, ERROR_ARITHMETIC_OVERFLOW);
        } else {
            lane.status.bytes += count;
        }
        if (s == Stream::In) {
            offset_ += count;
        } else if (!lane.status.error) {
            // A throwing consumer invalidates this stream but we still drain
            // it, so a child with a full stderr pipe can exit naturally. The
            // borrowed view expires when the callback returns (wipe/reuse below).
            try { on_data(s, std::string_view(lane.buffer, count)); }
            catch (...) { fail(lane, ERROR_UNHANDLED_EXCEPTION); }
        }
        ::SecureZeroMemory(lane.buffer, count);
        issue(s);
        return true;
    }

public:
    Pump() = default;
    Pump(Pump const&) = delete;
    Pump& operator=(Pump const&) = delete;
    ~Pump() noexcept { cancel_and_drain(); }

    // If inherit is true, call under the inheritance gate. *child is caller-owned on
    // success and must be closed in the parent before releasing that gate.
    // Only the child endpoint is inheritable, never the server or IOCP.
    bool open(Stream s, HANDLE* child, DWORD capacity = 65536, bool inherit = true) noexcept {
        if (!child || started_ || cancelled_ || index(s) >= lanes_.size() ||
            get(s).server.h || capacity > 65536) {
            ::SetLastError(ERROR_INVALID_PARAMETER);
            return false;
        }
        *child = nullptr;
        if (!port_.h) {
            port_.h = ::CreateIoCompletionPort(INVALID_HANDLE_VALUE, nullptr, 0, MAXDWORD);
            if (!port_.h) return false;
        }
        std::array<unsigned char, 16> random{};
        if (::BCryptGenRandom(nullptr, random.data(), static_cast<ULONG>(random.size()),
                             BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0) {
            ::SetLastError(ERROR_GEN_FAILURE);
            return false;
        }
        constexpr wchar_t prefix[] = LR"(\\.\pipe\cloudsync-child-)";
        constexpr wchar_t digits[] = L"0123456789abcdef";
        wchar_t name[sizeof(prefix) / sizeof(wchar_t) + 32]{};
        std::memcpy(name, prefix, sizeof prefix);
        auto pos = sizeof(prefix) / sizeof(wchar_t) - 1;
        for (auto b : random) {
            name[pos++] = digits[b >> 4];
            name[pos++] = digits[b & 15];
        }
        struct Security {
            PSECURITY_DESCRIPTOR sd{};
            ~Security() noexcept {
                const auto saved = ::GetLastError();
                if (sd) ::LocalFree(sd);
                ::SetLastError(saved);
            }
        } security;
        DWORD error{};
        try {
            if (!binary_event_pipe::detail::create_current_user_security_descriptor(security.sd, error)) {
                ::SetLastError(error);
                return false;
            }
        } catch (...) {
            ::SetLastError(ERROR_NOT_ENOUGH_MEMORY);
            return false;
        }
        SECURITY_ATTRIBUTES attr{sizeof attr, security.sd, FALSE};
        const bool writing = s == Stream::In;
        Handle server, client;
        server.h = ::CreateNamedPipeW(name, FILE_FLAG_FIRST_PIPE_INSTANCE | FILE_FLAG_OVERLAPPED |
            (writing ? PIPE_ACCESS_OUTBOUND : PIPE_ACCESS_INBOUND),
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            1, writing ? capacity : 0, writing ? 0 : capacity, 0, &attr);
        if (server.h == INVALID_HANDLE_VALUE) return false;
        // Self-connect before inheritance. A client may connect between
        // CreateNamedPipe and ConnectNamedPipe. No pending connect is needed.
        client.h = ::CreateFileW(name, writing ? GENERIC_READ : GENERIC_WRITE | FILE_READ_ATTRIBUTES,
            0, nullptr, OPEN_EXISTING, SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, nullptr);
        if (client.h == INVALID_HANDLE_VALUE) return false;
        ULONG pid{};
        if (!::GetNamedPipeClientProcessId(server.h, &pid) || pid != ::GetCurrentProcessId()) {
            ::SetLastError(ERROR_ACCESS_DENIED);
            return false;
        }
        if (::CreateIoCompletionPort(server.h, port_.h, index(s), 0) != port_.h) return false;
        const DWORD access = SYNCHRONIZE | FILE_READ_ATTRIBUTES |
            (writing ? FILE_READ_DATA : FILE_WRITE_DATA | FILE_WRITE_ATTRIBUTES);
        HANDLE inherited{};
        if (!::DuplicateHandle(::GetCurrentProcess(), client.h, ::GetCurrentProcess(),
                              &inherited, access, inherit ? TRUE : FALSE, 0)) return false;
        *child = inherited;
        auto& lane = get(s);
        lane.server.h = std::exchange(server.h, nullptr);
        lane.status.done = false;
        return true;
    }

    // Borrowed input remains live until write_idle(), In.done, or cancellation.
    // No heap allocation is required on the completion path.
    bool start(std::string_view input = {}, bool interactive = false) noexcept {
        if (!port_.h || started_ || cancelled_ ||
            ((!input.empty() || interactive) && get(Stream::In).status.done)) return false;
        started_ = true;
        interactive_ = interactive;
        input_ = input;
        issue(Stream::Out);
        issue(Stream::Err);
        issue(Stream::In);
        for (auto const& lane : lanes_) if (lane.status.error) return false;
        return true;
    }
    bool write_idle() const noexcept {
        auto const& in = lanes_[index(Stream::In)];
        return started_ && !in.pending && !in.status.error && input_.empty();
    }
    // Same borrowed lifetime as start(): keep input live until write_idle(),
    // In.done, or cancellation; not merely until this function returns.
    bool write(std::string_view input) noexcept {
        if (!interactive_ || !write_idle() || get(Stream::In).status.done) return false;
        input_ = input;
        issue(Stream::In);
        return !get(Stream::In).status.error;
    }
    bool close_input() noexcept {
        auto& in = get(Stream::In);
        if (!write_idle() || in.status.done) return false;
        finish(in, ERROR_SUCCESS);
        return true;
    }
    Status status(Stream s) const noexcept { return lanes_[index(s)].status; }
    bool done() const noexcept {
        for (auto const& lane : lanes_) if (!lane.status.done) return false;
        return true;
    }
    // At most one completion per call, so the coordinator can recheck its
    // deadline and process state. No callback may reenter or destroy the pump.
    template<class OnData>
    bool poll(DWORD ms, OnData&& on_data) noexcept {
        return pending_ && next(ms, on_data);
    }
    // Cancellation requests retirement, not completion: pending OVERLAPPED
    // storage and buffers remain owned by this Pump until packets are drained.
    void begin_cancel() noexcept {
        if (cancelled_) return;
        cancelled_ = true;
        for (auto& lane : lanes_) {
            if (lane.pending) {
                // ERROR_NOT_FOUND can mean that a completion is already queued.
                (void)::CancelIoEx(lane.server.h, &lane.ov);
            } else if (!lane.status.done) {
                finish(lane, ERROR_OPERATION_ABORTED);
            }
        }
    }
    // Timer-driven owners keep this Pump alive across a pending cancel.
    // Never wait on UI, even if CancelIoEx raced with a queued completion.
    // A false result requires the owner to keep polling with the Pump alive.
    bool try_cancel_and_drain() noexcept {
        begin_cancel();
        while (pending_) {
            if (!next(0, [](Stream, std::string_view) noexcept {})) return false;
        }
        cancel_and_drain();
        return true;
    }
    // Blocking final drain for a non-UI owner; timer-driven owners must use
    // try_cancel_and_drain before destroying the Pump.
    void cancel_and_drain() noexcept {
        begin_cancel();
        while (pending_) next(INFINITE, [](Stream, std::string_view) noexcept {});
        input_ = {};
        port_.close();
    }
};
} // namespace child_pipe_iocp
