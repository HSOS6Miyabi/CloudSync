// Pure Win32 + STL child process runner with CommandLineToArgvW-compliant
// quoting, allowlisted/wiped environment blocks, separated/merged/nul stderr,
// concurrent non-blocking stdout/stderr draining, cancellation/timeout
// termination, and guaranteed post-exit full pipe drain.
//
// Zero WinUI / WinRT dependencies.
// Required Win32 libraries: kernel32.lib (standard).
#pragma once

#ifndef CLOUDSYNC_PROCESS_RUNNER_H
#define CLOUDSYNC_PROCESS_RUNNER_H

#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <cwctype>
#include <filesystem>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

namespace process_runner {

// Movable, non-copyable RAII wrapper for Win32 HANDLEs.
// Treats both nullptr and INVALID_HANDLE_VALUE as invalid/empty.
struct UniqueHandle {
    UniqueHandle() noexcept = default;
    explicit UniqueHandle(HANDLE handle) noexcept
        : handle_(is_valid(handle) ? handle : nullptr) {}

    UniqueHandle(UniqueHandle const&) = delete;
    UniqueHandle& operator=(UniqueHandle const&) = delete;

    UniqueHandle(UniqueHandle&& other) noexcept
        : handle_(std::exchange(other.handle_, nullptr)) {}

    UniqueHandle& operator=(UniqueHandle&& other) noexcept {
        if (this != &other) {
            reset();
            handle_ = std::exchange(other.handle_, nullptr);
        }
        return *this;
    }

    ~UniqueHandle() noexcept { reset(); }

    static constexpr bool is_valid(HANDLE handle) noexcept {
        return handle != nullptr && handle != INVALID_HANDLE_VALUE;
    }

    [[nodiscard]] HANDLE get() const noexcept { return handle_; }
    [[nodiscard]] explicit operator bool() const noexcept { return is_valid(handle_); }

    HANDLE release() noexcept { return std::exchange(handle_, nullptr); }

    void reset(HANDLE next = nullptr) noexcept {
        if (is_valid(handle_)) {
            ::CloseHandle(handle_);
        }
        handle_ = is_valid(next) ? next : nullptr;
    }

    HANDLE* put() noexcept {
        reset();
        return &handle_;
    }

private:
    HANDLE handle_{nullptr};
};

// Quotes a single Windows command-line argument according to CommandLineToArgvW
// and MSVC CRT parsing rules (handles empty strings, spaces, tabs, embedded
// double quotes, and runs of backslashes before quotes or end-of-argument).
[[nodiscard]] inline std::wstring quote_windows_arg(std::wstring_view raw) {
    if (raw.empty()) {
        return L"\"\"";
    }

    bool needs_quotes = false;
    for (wchar_t ch : raw) {
        if (ch == L' ' || ch == L'\t' || ch == L'\n' || ch == L'\r' || ch == L'\v' || ch == L'"') {
            needs_quotes = true;
            break;
        }
    }
    if (!needs_quotes) {
        return std::wstring(raw);
    }

    std::wstring out;
    out.reserve(raw.size() + 4);
    out.push_back(L'"');

    std::size_t backslashes = 0;
    for (wchar_t ch : raw) {
        if (ch == L'\\') {
            ++backslashes;
        } else if (ch == L'"') {
            // Double all preceding backslashes and escape the embedded quote.
            out.append(backslashes * 2 + 1, L'\\');
            out.push_back(L'"');
            backslashes = 0;
        } else {
            if (backslashes > 0) {
                out.append(backslashes, L'\\');
                backslashes = 0;
            }
            out.push_back(ch);
        }
    }

    // Double any trailing backslashes so they do not escape the closing quote.
    if (backslashes > 0) {
        out.append(backslashes * 2, L'\\');
    }
    out.push_back(L'"');
    return out;
}

[[nodiscard]] inline std::wstring build_command_line(
    std::filesystem::path const& exe,
    std::span<std::wstring_view const> args) {
    std::wstring cmd = quote_windows_arg(exe.wstring());
    for (std::wstring_view arg : args) {
        cmd.push_back(L' ');
        cmd.append(quote_windows_arg(arg));
    }
    return cmd;
}

[[nodiscard]] inline std::wstring build_command_line(
    std::filesystem::path const& exe,
    std::vector<std::wstring> const& args) {
    std::wstring cmd = quote_windows_arg(exe.wstring());
    for (std::wstring const& arg : args) {
        cmd.push_back(L' ');
        cmd.append(quote_windows_arg(arg));
    }
    return cmd;
}

namespace detail {

inline void secure_wipe_string(std::wstring& value) noexcept {
    if (!value.empty()) {
        ::SecureZeroMemory(value.data(), value.size() * sizeof(wchar_t));
        value.clear();
    }
}

inline void secure_wipe_buffer(std::vector<wchar_t>& buffer) noexcept {
    if (!buffer.empty()) {
        ::SecureZeroMemory(buffer.data(), buffer.size() * sizeof(wchar_t));
        buffer.clear();
    }
}

[[nodiscard]] inline bool ascii_iequals(std::wstring_view a, std::wstring_view b) noexcept {
    if (a.size() != b.size()) {
        return false;
    }
    for (std::size_t i = 0; i < a.size(); ++i) {
        wchar_t ca = a[i];
        wchar_t cb = b[i];
        if (ca >= L'A' && ca <= L'Z') ca = static_cast<wchar_t>(ca - L'A' + L'a');
        if (cb >= L'A' && cb <= L'Z') cb = static_cast<wchar_t>(cb - L'A' + L'a');
        if (ca != cb) {
            return false;
        }
    }
    return true;
}

[[nodiscard]] inline bool env_name_less(std::wstring_view a, std::wstring_view b) noexcept {
    const std::size_t common = (std::min)(a.size(), b.size());
    for (std::size_t i = 0; i < common; ++i) {
        wchar_t ca = a[i];
        wchar_t cb = b[i];
        if (ca >= L'A' && ca <= L'Z') ca = static_cast<wchar_t>(ca - L'A' + L'a');
        if (cb >= L'A' && cb <= L'Z') cb = static_cast<wchar_t>(cb - L'A' + L'a');
        if (ca != cb) {
            return ca < cb;
        }
    }
    return a.size() < b.size();
}

// Conservative allowlist of safe Windows OS runtime variables.
// Never includes credentials, tokens, passwords, or proxy URLs.
inline constexpr std::array<std::wstring_view, 29> kSafeOsEnvAllowlist = {
    L"ALLUSERSPROFILE",
    L"APPDATA",
    L"COMMONPROGRAMFILES",
    L"COMMONPROGRAMFILES(X86)",
    L"COMMONPROGRAMW6432",
    L"COMPUTERNAME",
    L"COMSPEC",
    L"DRIVERDATA",
    L"HOMEDRIVE",
    L"HOMEPATH",
    L"LOCALAPPDATA",
    L"NUMBER_OF_PROCESSORS",
    L"OS",
    L"PATH",
    L"PATHEXT",
    L"PROCESSOR_ARCHITECTURE",
    L"PROCESSOR_IDENTIFIER",
    L"PROCESSOR_LEVEL",
    L"PROCESSOR_REVISION",
    L"PROGRAMDATA",
    L"PROGRAMFILES",
    L"PROGRAMFILES(X86)",
    L"PROGRAMW6432",
    L"PUBLIC",
    L"SESSIONNAME",
    L"SYSTEMDRIVE",
    L"SYSTEMROOT",
    L"TEMP",
    L"TMP",
};

inline constexpr std::array<std::wstring_view, 4> kSafeUserIdentityAllowlist = {
    L"USERDOMAIN",
    L"USERDOMAIN_ROAMINGPROFILE",
    L"USERNAME",
    L"USERPROFILE",
};

[[nodiscard]] inline bool is_allowlisted_os_var(std::wstring_view name) noexcept {
    if (ascii_iequals(name, L"WINDIR")) {
        return true;
    }
    for (std::wstring_view allowed : kSafeOsEnvAllowlist) {
        if (ascii_iequals(name, allowed)) {
            return true;
        }
    }
    for (std::wstring_view allowed : kSafeUserIdentityAllowlist) {
        if (ascii_iequals(name, allowed)) {
            return true;
        }
    }
    return false;
}

} // namespace detail

// Allowlisted Windows environment block with explicit secret overrides.
// Non-copyable to avoid accidental unzeroed copies of secret values.
// Securely zeroes all stored keys, values, and materialized UTF-16 block
// on wipe() and destruction.
struct SanitizedEnvBlock {
    struct Entry {
        std::wstring name;
        std::wstring value;
    };

    SanitizedEnvBlock() = default;
    SanitizedEnvBlock(SanitizedEnvBlock const&) = delete;
    SanitizedEnvBlock& operator=(SanitizedEnvBlock const&) = delete;

    SanitizedEnvBlock(SanitizedEnvBlock&& other) noexcept
        : entries_(std::move(other.entries_)),
          materialized_(std::move(other.materialized_)),
          dirty_(other.dirty_) {
        other.entries_.clear();
        other.materialized_.clear();
        other.dirty_ = true;
    }

    SanitizedEnvBlock& operator=(SanitizedEnvBlock&& other) noexcept {
        if (this != &other) {
            wipe();
            entries_ = std::move(other.entries_);
            materialized_ = std::move(other.materialized_);
            dirty_ = other.dirty_;
            other.entries_.clear();
            other.materialized_.clear();
            other.dirty_ = true;
        }
        return *this;
    }

    ~SanitizedEnvBlock() noexcept { wipe(); }

    // Populates a new environment block from the current process using only
    // the safe OS variable allowlist. Fails closed to an empty block if the
    // process environment cannot be read.
    [[nodiscard]] static SanitizedEnvBlock from_current_process_allowlist() {
        SanitizedEnvBlock env;
        LPWCH raw_block = ::GetEnvironmentStringsW();
        if (!raw_block) {
            return env;
        }
        for (wchar_t const* p = raw_block; *p != L'\0'; p += std::wcslen(p) + 1) {
            std::wstring_view entry(p);
            // Skip drive-specific pseudo variables such as "=C:=C:\..."
            if (entry.empty() || entry.front() == L'=') {
                continue;
            }
            const std::size_t eq = entry.find(L'=');
            if (eq == std::wstring_view::npos || eq == 0) {
                continue;
            }
            std::wstring_view name = entry.substr(0, eq);
            std::wstring_view value = entry.substr(eq + 1);
            if (detail::is_allowlisted_os_var(name)) {
                env.set(name, value);
            }
        }
        ::FreeEnvironmentStringsW(raw_block);
        return env;
    }

    // Sets or replaces an environment variable (case-insensitive key match).
    // Returns false if name is empty or contains '=' / NUL, or value contains NUL.
    bool set(std::wstring_view name, std::wstring_view value) {
        if (name.empty() || name.find(L'=') != std::wstring_view::npos ||
            name.find(L'\0') != std::wstring_view::npos ||
            value.find(L'\0') != std::wstring_view::npos) {
            return false;
        }
        dirty_ = true;
        for (auto& item : entries_) {
            if (detail::ascii_iequals(item.name, name)) {
                detail::secure_wipe_string(item.value);
                item.name.assign(name);
                item.value.assign(value);
                return true;
            }
        }
        entries_.push_back(Entry{std::wstring(name), std::wstring(value)});
        return true;
    }

    // Removes an environment variable (case-insensitive) and zeroes its memory.
    bool remove(std::wstring_view name) noexcept {
        for (auto it = entries_.begin(); it != entries_.end(); ++it) {
            if (detail::ascii_iequals(it->name, name)) {
                detail::secure_wipe_string(it->name);
                detail::secure_wipe_string(it->value);
                entries_.erase(it);
                dirty_ = true;
                return true;
            }
        }
        return false;
    }

    [[nodiscard]] bool contains(std::wstring_view name) const noexcept {
        for (auto const& item : entries_) {
            if (detail::ascii_iequals(item.name, name)) {
                return true;
            }
        }
        return false;
    }

    [[nodiscard]] std::optional<std::wstring_view> get(std::wstring_view name) const noexcept {
        for (auto const& item : entries_) {
            if (detail::ascii_iequals(item.name, name)) {
                return std::wstring_view(item.value);
            }
        }
        return std::nullopt;
    }

    [[nodiscard]] std::size_t size() const noexcept { return entries_.size(); }
    [[nodiscard]] bool empty() const noexcept { return entries_.empty(); }

    // Materializes a sorted, double-NUL-terminated UTF-16 block suitable for
    // CreateProcessW(..., CREATE_UNICODE_ENVIRONMENT, ...).
    // Never returns an empty buffer (fail-closed "{L'\0', L'\0'}").
    [[nodiscard]] std::vector<wchar_t>& materialize() {
        if (!dirty_ && materialized_.size() >= 2) {
            return materialized_;
        }
        detail::secure_wipe_buffer(materialized_);

        std::sort(entries_.begin(), entries_.end(), [](Entry const& a, Entry const& b) {
            return detail::env_name_less(a.name, b.name);
        });

        for (auto const& item : entries_) {
            materialized_.insert(materialized_.end(), item.name.begin(), item.name.end());
            materialized_.push_back(L'=');
            materialized_.insert(materialized_.end(), item.value.begin(), item.value.end());
            materialized_.push_back(L'\0');
        }
        if (materialized_.empty()) {
            materialized_.push_back(L'\0');
        }
        materialized_.push_back(L'\0');
        dirty_ = false;
        return materialized_;
    }

    // Returns pointer to the materialized UTF-16 block (materializing if needed).
    [[nodiscard]] wchar_t* data() { return materialize().data(); }

    // Read-only view of the currently materialized block (empty if not yet materialized or wiped).
    [[nodiscard]] std::span<wchar_t const> materialized_span() const noexcept {
        return materialized_;
    }

    // Securely zeroes every stored key/value and the materialized buffer.
    void wipe() noexcept {
        for (auto& item : entries_) {
            detail::secure_wipe_string(item.name);
            detail::secure_wipe_string(item.value);
        }
        entries_.clear();
        detail::secure_wipe_buffer(materialized_);
        dirty_ = true;
    }

private:
    std::vector<Entry> entries_;
    std::vector<wchar_t> materialized_;
    bool dirty_{true};
};

enum class StderrMode {
    SeparatePipe,
    SinkToNul,
    MergeWithStdout,
};

struct RunOptions {
    std::chrono::milliseconds timeout{std::chrono::seconds(30)};
    std::size_t max_stdout_bytes{16u * 1024u * 1024u};
    std::size_t max_stderr_bytes{4u * 1024u * 1024u};
    StderrMode stderr_mode{StderrMode::SeparatePipe};
    std::atomic<bool> const* cancel_flag{nullptr};
    std::string_view stdin_utf8{};
    bool use_proc_thread_attr_handle_list{true};
    std::filesystem::path working_directory{};
    DWORD creation_flags{CREATE_NO_WINDOW};
    std::chrono::milliseconds post_exit_drain_limit{std::chrono::seconds(2)};
};

struct RunResult {
    DWORD exit_code{0};
    std::string stdout_bytes;
    std::string stderr_bytes;
    bool timed_out{false};
    bool cancelled{false};
    bool truncated{false};
    bool launch_failed{false};
    DWORD win32_error{0};

    [[nodiscard]] bool ok() const noexcept {
        return !launch_failed && !timed_out && !cancelled && !truncated && exit_code == 0;
    }
};

namespace detail {

struct ProcThreadAttrListGuard {
    std::vector<std::byte> storage;
    LPPROC_THREAD_ATTRIBUTE_LIST list{nullptr};
    bool initialized{false};

    ~ProcThreadAttrListGuard() noexcept {
        if (initialized && list) {
            ::DeleteProcThreadAttributeList(list);
        }
    }

    bool init_handle_list(std::span<HANDLE> handles) {
        if (handles.empty()) {
            return false;
        }
        SIZE_T required = 0;
        ::InitializeProcThreadAttributeList(nullptr, 1, 0, &required);
        if (required == 0) {
            return false;
        }
        storage.resize(required);
        list = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(storage.data());
        if (!::InitializeProcThreadAttributeList(list, 1, 0, &required)) {
            list = nullptr;
            return false;
        }
        initialized = true;
        if (!::UpdateProcThreadAttribute(
                list,
                0,
                PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                handles.data(),
                handles.size() * sizeof(HANDLE),
                nullptr,
                nullptr)) {
            return false;
        }
        return true;
    }
};

enum class PipeDrainStep {
    ReadData,
    EmptyOpen,
    BrokenPipe,
};

inline PipeDrainStep drain_pipe_once(
    HANDLE pipe,
    std::string& sink,
    std::size_t max_bytes,
    bool& truncated) {
    DWORD available = 0;
    if (!::PeekNamedPipe(pipe, nullptr, 0, nullptr, &available, nullptr)) {
        return PipeDrainStep::BrokenPipe;
    }
    if (available == 0) {
        return PipeDrainStep::EmptyOpen;
    }

    char buffer[8192];
    const DWORD to_read = (std::min)(available, static_cast<DWORD>(sizeof(buffer)));
    DWORD got = 0;
    if (!::ReadFile(pipe, buffer, to_read, &got, nullptr) || got == 0) {
        return PipeDrainStep::BrokenPipe;
    }

    if (sink.size() < max_bytes) {
        const std::size_t room = max_bytes - sink.size();
        const std::size_t keep = (std::min)(room, static_cast<std::size_t>(got));
        sink.append(buffer, keep);
        if (keep < static_cast<std::size_t>(got)) {
            truncated = true;
        }
    } else {
        truncated = true;
    }
    return PipeDrainStep::ReadData;
}

inline void write_all_pipe(HANDLE pipe, std::string_view data) noexcept {
    std::size_t offset = 0;
    while (offset < data.size()) {
        const std::size_t remaining = data.size() - offset;
        const DWORD chunk = static_cast<DWORD>((std::min)(remaining, std::size_t{65536}));
        DWORD written = 0;
        if (!::WriteFile(pipe, data.data() + offset, chunk, &written, nullptr) || written == 0) {
            break;
        }
        offset += written;
    }
}

} // namespace detail

// Runs a child process with explicit sanitized environment, concurrent
// non-blocking PeekNamedPipe + ReadFile on stdout and stderr, cancel/timeout
// enforcement via TerminateProcess, and guaranteed full post-exit drain until
// ERROR_BROKEN_PIPE.
[[nodiscard]] inline RunResult run_process(
    std::filesystem::path const& exe,
    std::wstring_view args,
    SanitizedEnvBlock& env,
    RunOptions const& opts = {}) {
    RunResult result{};

    if (opts.cancel_flag && opts.cancel_flag->load(std::memory_order_acquire)) {
        result.cancelled = true;
        return result;
    }

    std::wstring cmd = quote_windows_arg(exe.wstring());
    if (!args.empty()) {
        cmd.push_back(L' ');
        cmd.append(args);
    }

    SECURITY_ATTRIBUTES inheritable_sa{};
    inheritable_sa.nLength = sizeof(inheritable_sa);
    inheritable_sa.lpSecurityDescriptor = nullptr;
    inheritable_sa.bInheritHandle = TRUE;

    UniqueHandle stdout_read;
    UniqueHandle stdout_write;
    if (!::CreatePipe(stdout_read.put(), stdout_write.put(), &inheritable_sa, 0)) {
        result.launch_failed = true;
        result.win32_error = ::GetLastError();
        return result;
    }
    ::SetHandleInformation(stdout_read.get(), HANDLE_FLAG_INHERIT, 0);

    UniqueHandle stderr_read;
    UniqueHandle stderr_write;
    UniqueHandle nul_err;
    HANDLE child_stderr = stdout_write.get();

    if (opts.stderr_mode == StderrMode::SeparatePipe) {
        if (!::CreatePipe(stderr_read.put(), stderr_write.put(), &inheritable_sa, 0)) {
            result.launch_failed = true;
            result.win32_error = ::GetLastError();
            return result;
        }
        ::SetHandleInformation(stderr_read.get(), HANDLE_FLAG_INHERIT, 0);
        child_stderr = stderr_write.get();
    } else if (opts.stderr_mode == StderrMode::SinkToNul) {
        nul_err.reset(::CreateFileW(
            L"NUL",
            GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            &inheritable_sa,
            OPEN_EXISTING,
            0,
            nullptr));
        if (!nul_err) {
            result.launch_failed = true;
            result.win32_error = ::GetLastError();
            return result;
        }
        child_stderr = nul_err.get();
    }

    UniqueHandle stdin_read;
    UniqueHandle stdin_write;
    UniqueHandle nul_in;
    HANDLE child_stdin = nullptr;

    if (!opts.stdin_utf8.empty()) {
        const DWORD pipe_hint = static_cast<DWORD>(
            (std::clamp)(opts.stdin_utf8.size() + 64, std::size_t{4096}, std::size_t{65536}));
        if (!::CreatePipe(stdin_read.put(), stdin_write.put(), &inheritable_sa, pipe_hint)) {
            result.launch_failed = true;
            result.win32_error = ::GetLastError();
            return result;
        }
        ::SetHandleInformation(stdin_write.get(), HANDLE_FLAG_INHERIT, 0);
        child_stdin = stdin_read.get();
    } else {
        nul_in.reset(::CreateFileW(
            L"NUL",
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            &inheritable_sa,
            OPEN_EXISTING,
            0,
            nullptr));
        if (!nul_in) {
            result.launch_failed = true;
            result.win32_error = ::GetLastError();
            return result;
        }
        child_stdin = nul_in.get();
    }

    // Build deduplicated handle list for PROC_THREAD_ATTRIBUTE_HANDLE_LIST.
    std::array<HANDLE, 3> inherit_handles{};
    std::size_t inherit_count = 0;
    auto add_unique_handle = [&](HANDLE h) {
        if (!UniqueHandle::is_valid(h)) return;
        for (std::size_t i = 0; i < inherit_count; ++i) {
            if (inherit_handles[i] == h) return;
        }
        inherit_handles[inherit_count++] = h;
    };
    add_unique_handle(child_stdin);
    add_unique_handle(stdout_write.get());
    add_unique_handle(child_stderr);

    STARTUPINFOEXW siex{};
    siex.StartupInfo.cb = sizeof(STARTUPINFOW);
    siex.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    siex.StartupInfo.hStdInput = child_stdin;
    siex.StartupInfo.hStdOutput = stdout_write.get();
    siex.StartupInfo.hStdError = child_stderr;

    DWORD creation_flags = opts.creation_flags | CREATE_UNICODE_ENVIRONMENT;
    detail::ProcThreadAttrListGuard attr_guard;
    if (opts.use_proc_thread_attr_handle_list && inherit_count > 0) {
        if (attr_guard.init_handle_list(std::span<HANDLE>(inherit_handles.data(), inherit_count))) {
            siex.StartupInfo.cb = sizeof(STARTUPINFOEXW);
            siex.lpAttributeList = attr_guard.list;
            creation_flags |= EXTENDED_STARTUPINFO_PRESENT;
        }
    }

    // Use a temporary materialized copy for CreateProcessW and zero it right after spawn.
    std::vector<wchar_t> env_copy = env.materialize();
    wchar_t const* cwd = opts.working_directory.empty() ? nullptr : opts.working_directory.c_str();

    PROCESS_INFORMATION pi{};
    const BOOL created = ::CreateProcessW(
        exe.c_str(),
        cmd.data(),
        nullptr,
        nullptr,
        TRUE,
        creation_flags,
        env_copy.data(),
        cwd,
        &siex.StartupInfo,
        &pi);
    const DWORD create_err = created ? ERROR_SUCCESS : ::GetLastError();
    detail::secure_wipe_buffer(env_copy);

    // Close parent copies of all child-side handles immediately so EOF/broken-pipe
    // triggers cleanly as soon as the child exits.
    stdout_write.reset();
    stderr_write.reset();
    nul_err.reset();
    stdin_read.reset();
    nul_in.reset();

    if (!created) {
        result.launch_failed = true;
        result.win32_error = create_err;
        return result;
    }

    UniqueHandle proc_handle(pi.hProcess);
    UniqueHandle thread_handle(pi.hThread);
    thread_handle.reset();

    // Feed stdin asynchronously if large to avoid pipe deadlocks; small inputs
    // fit directly in the pre-sized kernel pipe buffer.
    std::thread stdin_thread;
    if (stdin_write) {
        if (opts.stdin_utf8.size() <= 4096) {
            detail::write_all_pipe(stdin_write.get(), opts.stdin_utf8);
            stdin_write.reset();
        } else {
            HANDLE raw_stdin = stdin_write.release();
            std::string stdin_payload(opts.stdin_utf8);
            stdin_thread = std::thread([raw_stdin, payload = std::move(stdin_payload)]() mutable {
                detail::write_all_pipe(raw_stdin, payload);
                ::CloseHandle(raw_stdin);
            });
        }
    }

    const auto start_time = std::chrono::steady_clock::now();
    const bool has_timeout = opts.timeout.count() > 0;
    const auto deadline = start_time + opts.timeout;

    bool child_exited = false;
    std::chrono::steady_clock::time_point exit_observed_at{};
    bool stdout_closed = false;
    bool stderr_closed = !static_cast<bool>(stderr_read);

    while (!child_exited || !stdout_closed || !stderr_closed) {
        bool progressed = false;

        if (!stdout_closed) {
            const auto step = detail::drain_pipe_once(
                stdout_read.get(), result.stdout_bytes, opts.max_stdout_bytes, result.truncated);
            if (step == detail::PipeDrainStep::ReadData) {
                progressed = true;
            } else if (step == detail::PipeDrainStep::BrokenPipe) {
                stdout_closed = true;
                progressed = true;
            }
        }

        if (!stderr_closed) {
            const auto step = detail::drain_pipe_once(
                stderr_read.get(), result.stderr_bytes, opts.max_stderr_bytes, result.truncated);
            if (step == detail::PipeDrainStep::ReadData) {
                progressed = true;
            } else if (step == detail::PipeDrainStep::BrokenPipe) {
                stderr_closed = true;
                progressed = true;
            }
        }

        if (progressed) {
            continue;
        }

        if (opts.cancel_flag && opts.cancel_flag->load(std::memory_order_acquire)) {
            result.cancelled = true;
            if (!child_exited) {
                ::TerminateProcess(proc_handle.get(), ERROR_CANCELLED);
                ::WaitForSingleObject(proc_handle.get(), 2000);
                child_exited = true;
            }
            break;
        }

        const auto now = std::chrono::steady_clock::now();
        if (has_timeout && now >= deadline) {
            if (!child_exited) {
                result.timed_out = true;
                ::TerminateProcess(proc_handle.get(), ERROR_TIMEOUT);
                ::WaitForSingleObject(proc_handle.get(), 2000);
                child_exited = true;
            }
            break;
        }

        if (!child_exited) {
            DWORD wait_ms = 10;
            if (has_timeout) {
                const auto rem_ms = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
                if (rem_ms <= 0) {
                    continue;
                }
                wait_ms = static_cast<DWORD>((std::min<long long>)(rem_ms, 10));
            }
            const DWORD wait_rc = ::WaitForSingleObject(proc_handle.get(), wait_ms);
            if (wait_rc == WAIT_OBJECT_0) {
                child_exited = true;
                exit_observed_at = std::chrono::steady_clock::now();
                // Immediately loop to drain all remaining buffered pipe bytes until ERROR_BROKEN_PIPE.
                continue;
            }
        } else {
            // Child has exited and pipes currently report 0 bytes available without
            // ERROR_BROKEN_PIPE yet (e.g. brief kernel teardown or an orphaned grandchild).
            if (now - exit_observed_at >= opts.post_exit_drain_limit) {
                break;
            }
            ::Sleep(5);
        }
    }

    if (stdin_thread.joinable()) {
        stdin_thread.join();
    }

    DWORD code = 1;
    if (::GetExitCodeProcess(proc_handle.get(), &code)) {
        result.exit_code = code;
    } else {
        result.win32_error = ::GetLastError();
    }
    return result;
}

} // namespace process_runner

#endif // CLOUDSYNC_PROCESS_RUNNER_H
