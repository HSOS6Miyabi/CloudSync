#pragma once
// One inbound byte stream and one outstanding operation. Both the CSAE event
// server and the advisory reader are driven on the existing Desktop timer.
// No thread, peeking, or waiting for a writer on the receive path.
#include <windows.h>
#include <cstddef>
#include <utility>

namespace pipe_input_iocp {
template<std::size_t Capacity>
class Receiver final {
    HANDLE pipe_{};
    HANDLE port_{};
    OVERLAPPED op_{};
    enum class Pending { None, Accept, Read } pending_{};
    bool connected_{};

    DWORD completion(DWORD& count, DWORD timeout) noexcept {
        ULONG_PTR key{};
        OVERLAPPED* completed{};
        const BOOL ok = ::GetQueuedCompletionStatus(port_, &count, &key, &completed, timeout);
        const DWORD error = ok ? ERROR_SUCCESS : ::GetLastError();
        if (!completed) return error == WAIT_TIMEOUT ? ERROR_IO_PENDING : error;
        // A private completion port has no unrelated completions.
        if (completed != &op_ || key != 1 || pending_ == Pending::None) return ERROR_INVALID_DATA;
        pending_ = Pending::None;
        return error;
    }
public:
    char bytes[Capacity]{};
    Receiver() = default;
    Receiver(Receiver const&) = delete;
    Receiver& operator=(Receiver const&) = delete;
    ~Receiver() noexcept { close(); }
    explicit operator bool() const noexcept { return pipe_ != nullptr; }
    bool connected() const noexcept { return connected_; }

    // The caller gives us an exclusive FILE_FLAG_OVERLAPPED server handle,
    // including on failure. An advisory client is already connected.
    DWORD adopt(HANDLE server, bool accept) noexcept {
        close();
        if (!server || server == INVALID_HANDLE_VALUE) return ERROR_INVALID_HANDLE;
        pipe_ = server;
        port_ = ::CreateIoCompletionPort(pipe_, nullptr, 1, 1);
        if (!port_) {
            const DWORD error = ::GetLastError();
            close();
            return error;
        }
        if (!accept) {
            connected_ = true;
            return ERROR_SUCCESS;
        }
        op_ = {};
        if (!::ConnectNamedPipe(pipe_, &op_)) {
            const DWORD error = ::GetLastError();
            if (error == ERROR_PIPE_CONNECTED) {
                // The peer connected before ConnectNamedPipe. No packet follows.
                connected_ = true;
                return ERROR_SUCCESS;
            }
            if (error != ERROR_IO_PENDING) {
                close();
                return error;
            }
        }
        // Do not enable FILE_SKIP_COMPLETION_PORT_ON_SUCCESS. Immediate
        // successes also queue one packet, which owns op_ until dequeued.
        pending_ = Pending::Accept;
        return ERROR_SUCCESS;
    }

    DWORD poll_connect() noexcept {
        if (connected_) return ERROR_SUCCESS;
        if (pending_ != Pending::Accept) return ERROR_PIPE_NOT_CONNECTED;
        DWORD ignored{};
        const auto status = completion(ignored, 0);
        connected_ = status == ERROR_SUCCESS;
        return status;
    }

    DWORD poll(DWORD& count) noexcept {
        count = 0;
        if (!connected_) return ERROR_PIPE_NOT_CONNECTED;
        if (pending_ == Pending::None) {
            op_ = {};
            if (!::ReadFile(pipe_, bytes, static_cast<DWORD>(sizeof bytes), nullptr, &op_)) {
                const DWORD error = ::GetLastError();
                if (error != ERROR_IO_PENDING) return error;
            }
            pending_ = Pending::Read;
        }
        const auto status = completion(count, 0);
        if (status != ERROR_SUCCESS) return status;
        if (count > sizeof bytes) return ERROR_INVALID_DATA;
        // A peer can write an empty message without closing the pipe.
        return count ? ERROR_SUCCESS : ERROR_IO_PENDING;
    }

    void close() noexcept {
        if (!pipe_) return;
        if (pending_ != Pending::None) {
            ::CancelIoEx(pipe_, &op_);
            // The request can have finished just before cancellation. In
            // either case we must collect its packet before reusing op_.
            DWORD ignored{};
            (void)completion(ignored, INFINITE);
        }
        if (connected_) ::DisconnectNamedPipe(pipe_);
        ::CloseHandle(pipe_);
        if (port_) ::CloseHandle(port_);
        pipe_ = port_ = nullptr;
        connected_ = false;
        ::SecureZeroMemory(bytes, sizeof bytes);
    }
};
} // namespace pipe_input_iocp
