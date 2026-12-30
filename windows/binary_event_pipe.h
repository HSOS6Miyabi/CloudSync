// Pure Win32 + STL framed binary CSAE v1 event pipe server/reader for
// long-running sync daemons (pairs with Rust src/sync_protocol.rs).
//
// Wire format (12-byte little-endian header + UTF-8 JSON payload):
//   offset 0..3  : magic[4] = {'C', 'S', 'A', 'E'}
//   offset 4     : uint8_t  version = 1
//   offset 5     : uint8_t  kind (1..6)
//   offset 6..7  : uint16_t flags = 0 (LE)
//   offset 8..11 : uint32_t length (LE, max 4 MiB)
//   offset 12..  : UTF-8 JSON payload bytes
//
// Zero WinUI / WinRT dependencies.
// Required Win32 libraries: advapi32.lib, bcrypt.lib.
#pragma once

#ifndef CLOUDSYNC_BINARY_EVENT_PIPE_H
#define CLOUDSYNC_BINARY_EVENT_PIPE_H

#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <bcrypt.h>
#include <sddl.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace binary_event_pipe {

inline constexpr std::array<std::uint8_t, 4> kMagic = {'C', 'S', 'A', 'E'};
inline constexpr std::uint8_t kProtocolVersion = 1;
inline constexpr std::size_t kHeaderSize = 12;
inline constexpr std::uint32_t kMaxPayloadBytes = 4u * 1024u * 1024u;

enum class EventKind : std::uint8_t {
    SyncLifecycle = 1,
    SyncError = 2,
    SyncSummary = 3,
    Activity = 4,
    Transfer = 5,
    ProviderNotice = 6,
};

[[nodiscard]] constexpr bool is_valid_event_kind(std::uint8_t raw) noexcept {
    return raw >= static_cast<std::uint8_t>(EventKind::SyncLifecycle) &&
           raw <= static_cast<std::uint8_t>(EventKind::ProviderNotice);
}

struct EventFrame {
    std::uint8_t version{kProtocolVersion};
    EventKind kind{EventKind::SyncLifecycle};
    std::uint16_t flags{0};
    std::string payload_utf8;
};

enum class ReadStatus {
    FrameReady,
    WouldBlock,
    WaitingForClient,
    EndOfStream,
    ProtocolError,
    IoError,
};

enum class ProtocolErrorCode {
    None,
    BadMagic,
    UnsupportedVersion,
    InvalidKind,
    PayloadTooLarge,
    TruncatedFrame,
};

struct FrameHeader {
    std::array<std::uint8_t, 4> magic{};
    std::uint8_t version{0};
    std::uint8_t kind{0};
    std::uint16_t flags{0};
    std::uint32_t length{0};
};

[[nodiscard]] inline std::array<std::uint8_t, kHeaderSize> encode_header(
    EventKind kind,
    std::uint16_t flags,
    std::uint32_t length,
    std::uint8_t version = kProtocolVersion) noexcept {
    std::array<std::uint8_t, kHeaderSize> out{};
    out[0] = kMagic[0];
    out[1] = kMagic[1];
    out[2] = kMagic[2];
    out[3] = kMagic[3];
    out[4] = version;
    out[5] = static_cast<std::uint8_t>(kind);
    out[6] = static_cast<std::uint8_t>(flags & 0xFFu);
    out[7] = static_cast<std::uint8_t>((flags >> 8) & 0xFFu);
    out[8] = static_cast<std::uint8_t>(length & 0xFFu);
    out[9] = static_cast<std::uint8_t>((length >> 8) & 0xFFu);
    out[10] = static_cast<std::uint8_t>((length >> 16) & 0xFFu);
    out[11] = static_cast<std::uint8_t>((length >> 24) & 0xFFu);
    return out;
}

[[nodiscard]] inline FrameHeader decode_header(std::span<std::uint8_t const, kHeaderSize> bytes) noexcept {
    FrameHeader hdr{};
    hdr.magic = {bytes[0], bytes[1], bytes[2], bytes[3]};
    hdr.version = bytes[4];
    hdr.kind = bytes[5];
    hdr.flags = static_cast<std::uint16_t>(
        static_cast<std::uint16_t>(bytes[6]) |
        (static_cast<std::uint16_t>(bytes[7]) << 8));
    hdr.length =
        static_cast<std::uint32_t>(bytes[8]) |
        (static_cast<std::uint32_t>(bytes[9]) << 8) |
        (static_cast<std::uint32_t>(bytes[10]) << 16) |
        (static_cast<std::uint32_t>(bytes[11]) << 24);
    return hdr;
}

[[nodiscard]] inline ProtocolErrorCode validate_header(FrameHeader const& hdr) noexcept {
    if (hdr.magic != kMagic) {
        return ProtocolErrorCode::BadMagic;
    }
    if (hdr.version != kProtocolVersion) {
        return ProtocolErrorCode::UnsupportedVersion;
    }
    if (!is_valid_event_kind(hdr.kind)) {
        return ProtocolErrorCode::InvalidKind;
    }
    if (hdr.length > kMaxPayloadBytes) {
        return ProtocolErrorCode::PayloadTooLarge;
    }
    return ProtocolErrorCode::None;
}

[[nodiscard]] inline bool encode_frame(EventFrame const& frame, std::vector<std::uint8_t>& out) {
    if (frame.version != kProtocolVersion ||
        !is_valid_event_kind(static_cast<std::uint8_t>(frame.kind)) ||
        frame.payload_utf8.size() > kMaxPayloadBytes) {
        return false;
    }
    const auto header = encode_header(
        frame.kind,
        frame.flags,
        static_cast<std::uint32_t>(frame.payload_utf8.size()),
        frame.version);
    out.clear();
    out.reserve(kHeaderSize + frame.payload_utf8.size());
    out.insert(out.end(), header.begin(), header.end());
    out.insert(
        out.end(),
        reinterpret_cast<std::uint8_t const*>(frame.payload_utf8.data()),
        reinterpret_cast<std::uint8_t const*>(frame.payload_utf8.data() + frame.payload_utf8.size()));
    return true;
}

// Incremental stream frame decoder with header-first validation so bad magic
// or oversized frames are rejected immediately upon receiving 12 bytes.
class FrameDecoder {
public:
    void reset() noexcept {
        buffer_.clear();
        offset_ = 0;
        error_ = ProtocolErrorCode::None;
    }

    void push_bytes(std::span<std::uint8_t const> bytes) {
        if (bytes.empty() || error_ != ProtocolErrorCode::None) {
            return;
        }
        compact_if_needed();
        buffer_.insert(buffer_.end(), bytes.begin(), bytes.end());
    }

    [[nodiscard]] std::size_t buffered_bytes() const noexcept {
        return buffer_.size() - offset_;
    }

    [[nodiscard]] ProtocolErrorCode error() const noexcept { return error_; }

    [[nodiscard]] ReadStatus try_pop(EventFrame& out) {
        if (error_ != ProtocolErrorCode::None) {
            return ReadStatus::ProtocolError;
        }
        if (buffered_bytes() < kHeaderSize) {
            return ReadStatus::WouldBlock;
        }

        const auto hdr = decode_header(
            std::span<std::uint8_t const, kHeaderSize>(buffer_.data() + offset_, kHeaderSize));
        const ProtocolErrorCode validation = validate_header(hdr);
        if (validation != ProtocolErrorCode::None) {
            error_ = validation;
            return ReadStatus::ProtocolError;
        }

        const std::size_t total_frame = kHeaderSize + static_cast<std::size_t>(hdr.length);
        if (buffered_bytes() < total_frame) {
            return ReadStatus::WouldBlock;
        }

        out.version = hdr.version;
        out.kind = static_cast<EventKind>(hdr.kind);
        out.flags = hdr.flags;
        out.payload_utf8.assign(
            reinterpret_cast<char const*>(buffer_.data() + offset_ + kHeaderSize),
            static_cast<std::size_t>(hdr.length));

        offset_ += total_frame;
        if (offset_ == buffer_.size()) {
            buffer_.clear();
            offset_ = 0;
        } else {
            compact_if_needed();
        }
        return ReadStatus::FrameReady;
    }

private:
    void compact_if_needed() {
        if (offset_ > 0 && (offset_ >= 65536 || offset_ * 2 >= buffer_.size())) {
            buffer_.erase(buffer_.begin(), buffer_.begin() + static_cast<std::ptrdiff_t>(offset_));
            offset_ = 0;
        }
    }

    std::vector<std::uint8_t> buffer_;
    std::size_t offset_{0};
    ProtocolErrorCode error_{ProtocolErrorCode::None};
};

namespace detail {

[[nodiscard]] inline std::wstring make_random_event_pipe_name() {
    std::array<unsigned char, 16> random_bytes{};
    const NTSTATUS status = ::BCryptGenRandom(
        nullptr,
        random_bytes.data(),
        static_cast<ULONG>(random_bytes.size()),
        BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    if (status < 0) {
        LARGE_INTEGER counter{};
        ::QueryPerformanceCounter(&counter);
        std::uint64_t state =
            ::GetTickCount64() ^
            (static_cast<std::uint64_t>(::GetCurrentProcessId()) * 0x9e3779b97f4a7c15ull) ^
            static_cast<std::uint64_t>(counter.QuadPart);
        for (std::size_t i = 0; i < random_bytes.size(); ++i) {
            state ^= state >> 12;
            state ^= state << 25;
            state ^= state >> 27;
            random_bytes[i] = static_cast<unsigned char>((state >> ((i % 8) * 8)) & 0xFFu);
        }
    }
    static constexpr wchar_t kHex[] = L"0123456789abcdef";
    std::wstring name = L"\\\\.\\pipe\\cloudsync-events-";
    name.reserve(name.size() + random_bytes.size() * 2);
    for (unsigned char b : random_bytes) {
        name.push_back(kHex[b >> 4]);
        name.push_back(kHex[b & 0x0Fu]);
    }
    return name;
}

// Builds a protected same-user-only DACL ("D:P(A;;GA;;;<current-user-SID>)").
// Caller must free returned PSECURITY_DESCRIPTOR with LocalFree.
[[nodiscard]] inline bool create_current_user_security_descriptor(
    PSECURITY_DESCRIPTOR& out_sd,
    DWORD& out_error) noexcept {
    out_sd = nullptr;
    out_error = ERROR_SUCCESS;

    HANDLE token = nullptr;
    if (!::OpenProcessToken(::GetCurrentProcess(), TOKEN_QUERY, &token)) {
        out_error = ::GetLastError();
        return false;
    }

    alignas(TOKEN_USER) BYTE storage[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE]{};
    DWORD required = 0;
    const BOOL got_user = ::GetTokenInformation(
        token, TokenUser, storage, static_cast<DWORD>(sizeof(storage)), &required);
    const DWORD token_err = got_user ? ERROR_SUCCESS : ::GetLastError();
    ::CloseHandle(token);
    if (!got_user) {
        out_error = token_err;
        return false;
    }

    LPWSTR sid_string = nullptr;
    if (!::ConvertSidToStringSidW(
            reinterpret_cast<TOKEN_USER const*>(storage)->User.Sid,
            &sid_string)) {
        out_error = ::GetLastError();
        return false;
    }

    std::wstring sddl = L"D:P(A;;GA;;;";
    sddl.append(sid_string);
    sddl.push_back(L')');
    ::LocalFree(sid_string);

    if (!::ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.c_str(),
            SDDL_REVISION_1,
            &out_sd,
            nullptr)) {
        out_error = ::GetLastError();
        out_sd = nullptr;
        return false;
    }
    return true;
}

} // namespace detail

// Non-blocking CSAE v1 binary event pipe server.
// Creates a same-user-DACL named pipe \\.\pipe\cloudsync-events-<random> with
// PIPE_REJECT_REMOTE_CLIENTS and FILE_FLAG_FIRST_PIPE_INSTANCE.
class BinaryEventPipeServer {
public:
    BinaryEventPipeServer() = default;
    BinaryEventPipeServer(BinaryEventPipeServer const&) = delete;
    BinaryEventPipeServer& operator=(BinaryEventPipeServer const&) = delete;
    BinaryEventPipeServer(BinaryEventPipeServer&&) = delete;
    BinaryEventPipeServer& operator=(BinaryEventPipeServer&&) = delete;

    ~BinaryEventPipeServer() noexcept { close(); }

    // Creates the named pipe and initiates non-blocking client accept.
    [[nodiscard]] bool open(std::wstring_view explicit_name = {}) {
        close();
        decoder_.reset();
        protocol_error_ = ProtocolErrorCode::None;
        last_win32_error_ = ERROR_SUCCESS;
        eof_ = false;
        connected_ = false;
        connect_pending_ = false;

        PSECURITY_DESCRIPTOR sd = nullptr;
        DWORD sd_err = ERROR_SUCCESS;
        if (!detail::create_current_user_security_descriptor(sd, sd_err)) {
            last_win32_error_ = sd_err;
            return false;
        }
        struct SdGuard {
            PSECURITY_DESCRIPTOR ptr;
            ~SdGuard() noexcept {
                if (ptr) ::LocalFree(ptr);
            }
        } sd_guard{sd};

        SECURITY_ATTRIBUTES sa{};
        sa.nLength = sizeof(sa);
        sa.lpSecurityDescriptor = sd;
        sa.bInheritHandle = FALSE;

        pipe_name_ = explicit_name.empty()
            ? detail::make_random_event_pipe_name()
            : std::wstring(explicit_name);

        connect_event_ = ::CreateEventW(nullptr, TRUE, FALSE, nullptr);
        read_event_ = ::CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (!connect_event_ || !read_event_) {
            last_win32_error_ = ::GetLastError();
            close();
            return false;
        }

        pipe_ = ::CreateNamedPipeW(
            pipe_name_.c_str(),
            PIPE_ACCESS_INBOUND | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            1,
            0,
            65536,
            0,
            &sa);
        if (pipe_ == INVALID_HANDLE_VALUE) {
            last_win32_error_ = ::GetLastError();
            close();
            return false;
        }

        std::memset(&connect_ov_, 0, sizeof(connect_ov_));
        connect_ov_.hEvent = connect_event_;

        const BOOL connected_now = ::ConnectNamedPipe(pipe_, &connect_ov_);
        if (connected_now) {
            connected_ = true;
            return true;
        }

        const DWORD err = ::GetLastError();
        if (err == ERROR_PIPE_CONNECTED) {
            connected_ = true;
            return true;
        }
        if (err == ERROR_IO_PENDING) {
            connect_pending_ = true;
            return true;
        }

        last_win32_error_ = err;
        close();
        return false;
    }

    void close() noexcept {
        if (pipe_ != INVALID_HANDLE_VALUE) {
            if (connect_pending_) {
                ::CancelIoEx(pipe_, &connect_ov_);
                DWORD ignored = 0;
                (void)::GetOverlappedResult(pipe_, &connect_ov_, &ignored, TRUE);
                connect_pending_ = false;
            }
            if (connected_) {
                ::DisconnectNamedPipe(pipe_);
                connected_ = false;
            }
            ::CloseHandle(pipe_);
            pipe_ = INVALID_HANDLE_VALUE;
        }
        if (connect_event_) {
            ::CloseHandle(connect_event_);
            connect_event_ = nullptr;
        }
        if (read_event_) {
            ::CloseHandle(read_event_);
            read_event_ = nullptr;
        }
        eof_ = false;
    }

    [[nodiscard]] bool is_open() const noexcept { return pipe_ != INVALID_HANDLE_VALUE; }
    [[nodiscard]] bool is_connected() const noexcept { return connected_; }
    [[nodiscard]] std::wstring const& pipe_name() const noexcept { return pipe_name_; }
    [[nodiscard]] DWORD last_win32_error() const noexcept { return last_win32_error_; }
    [[nodiscard]] ProtocolErrorCode protocol_error() const noexcept {
        return protocol_error_ != ProtocolErrorCode::None ? protocol_error_ : decoder_.error();
    }

    // Non-blocking check for pending client connection completion.
    [[nodiscard]] bool poll_connect() noexcept {
        if (connected_) {
            return true;
        }
        if (!connect_pending_ || pipe_ == INVALID_HANDLE_VALUE || !connect_event_) {
            return false;
        }
        if (::WaitForSingleObject(connect_event_, 0) != WAIT_OBJECT_0) {
            return false;
        }
        DWORD ignored = 0;
        if (::GetOverlappedResult(pipe_, &connect_ov_, &ignored, FALSE)) {
            connect_pending_ = false;
            connected_ = true;
            return true;
        }
        last_win32_error_ = ::GetLastError();
        connect_pending_ = false;
        return false;
    }

    // Non-blocking frame read. Pulls available bytes from the pipe into the
    // incremental decoder and returns at most one decoded CSAE v1 frame.
    [[nodiscard]] ReadStatus try_read_frame(EventFrame& out) {
        if (pipe_ == INVALID_HANDLE_VALUE) {
            return ReadStatus::IoError;
        }
        if (protocol_error() != ProtocolErrorCode::None) {
            return ReadStatus::ProtocolError;
        }
        if (!connected_ && !poll_connect()) {
            return ReadStatus::WaitingForClient;
        }

        // First deliver any complete frame already buffered.
        ReadStatus status = decoder_.try_pop(out);
        if (status == ReadStatus::FrameReady || status == ReadStatus::ProtocolError) {
            return status;
        }

        // Pump available kernel pipe bytes without blocking.
        while (!eof_) {
            DWORD available = 0;
            if (!::PeekNamedPipe(pipe_, nullptr, 0, nullptr, &available, nullptr)) {
                const DWORD err = ::GetLastError();
                if (err == ERROR_BROKEN_PIPE || err == ERROR_PIPE_NOT_CONNECTED) {
                    eof_ = true;
                    break;
                }
                last_win32_error_ = err;
                return ReadStatus::IoError;
            }
            if (available == 0) {
                break;
            }

            std::uint8_t chunk[16384];
            const DWORD to_read = (std::min)(available, static_cast<DWORD>(sizeof(chunk)));
            OVERLAPPED read_ov{};
            read_ov.hEvent = read_event_;
            ::ResetEvent(read_event_);

            DWORD got = 0;
            BOOL ok = ::ReadFile(pipe_, chunk, to_read, &got, &read_ov);
            if (!ok) {
                const DWORD err = ::GetLastError();
                if (err == ERROR_IO_PENDING) {
                    if (!::GetOverlappedResult(pipe_, &read_ov, &got, TRUE)) {
                        const DWORD ov_err = ::GetLastError();
                        if (ov_err == ERROR_BROKEN_PIPE || ov_err == ERROR_PIPE_NOT_CONNECTED) {
                            eof_ = true;
                            break;
                        }
                        last_win32_error_ = ov_err;
                        return ReadStatus::IoError;
                    }
                    ok = TRUE;
                } else if (err == ERROR_BROKEN_PIPE || err == ERROR_PIPE_NOT_CONNECTED) {
                    eof_ = true;
                    break;
                } else {
                    last_win32_error_ = err;
                    return ReadStatus::IoError;
                }
            }

            if (got == 0) {
                eof_ = true;
                break;
            }

            decoder_.push_bytes(std::span<std::uint8_t const>(chunk, got));
            status = decoder_.try_pop(out);
            if (status == ReadStatus::FrameReady || status == ReadStatus::ProtocolError) {
                return status;
            }
        }

        // Try one final pop in case bytes arrived right before EOF.
        status = decoder_.try_pop(out);
        if (status == ReadStatus::FrameReady || status == ReadStatus::ProtocolError) {
            return status;
        }

        if (eof_) {
            if (decoder_.buffered_bytes() > 0) {
                protocol_error_ = ProtocolErrorCode::TruncatedFrame;
                return ReadStatus::ProtocolError;
            }
            return ReadStatus::EndOfStream;
        }

        return ReadStatus::WouldBlock;
    }

    // Drains up to max_frames currently ready frames via callback(EventFrame&&).
    template <class Callback>
    ReadStatus drain_frames(
        Callback&& callback,
        std::size_t max_frames = (std::numeric_limits<std::size_t>::max)()) {
        std::size_t count = 0;
        while (count < max_frames) {
            EventFrame frame{};
            const ReadStatus status = try_read_frame(frame);
            if (status != ReadStatus::FrameReady) {
                return status;
            }
            callback(std::move(frame));
            ++count;
        }
        return ReadStatus::FrameReady;
    }

    // Drains up to max_frames currently ready frames into a vector.
    ReadStatus drain_frames(
        std::vector<EventFrame>& out,
        std::size_t max_frames = (std::numeric_limits<std::size_t>::max)()) {
        return drain_frames(
            [&](EventFrame&& frame) { out.push_back(std::move(frame)); },
            max_frames);
    }

private:
    std::wstring pipe_name_;
    HANDLE pipe_{INVALID_HANDLE_VALUE};
    HANDLE connect_event_{nullptr};
    HANDLE read_event_{nullptr};
    OVERLAPPED connect_ov_{};
    bool connected_{false};
    bool connect_pending_{false};
    bool eof_{false};
    DWORD last_win32_error_{ERROR_SUCCESS};
    ProtocolErrorCode protocol_error_{ProtocolErrorCode::None};
    FrameDecoder decoder_;
};

} // namespace binary_event_pipe

#endif // CLOUDSYNC_BINARY_EVENT_PIPE_H
