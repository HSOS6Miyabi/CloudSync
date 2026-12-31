// Pure Win32 + STL child process runner with CommandLineToArgvW-compliant
// quoting, allowlisted/wiped environment blocks, separated/merged/nul stderr,
// concurrent non-blocking stdout/stderr draining, cancellation/timeout
// termination, and bounded post-exit pipe drain.
//
// Zero WinUI / WinRT dependencies.
// Required Win32 libraries: kernel32.lib, advapi32.lib, bcrypt.lib.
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
#include <utility>
#include <vector>
#include "child_pipe_iocp.h"
#include "managed_picker_inheritance_window.h"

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
    // Optional separate deadline for the process after both output streams close.
    std::chrono::milliseconds after_eof_timeout{0};
    bool null_stdin{false};
    // A possibly committed mutation must not be killed or replayed.
    // Callers opting out must report an interrupted result as uncertain.
    bool terminate_on_interrupt{true};
    bool allow_stderr_truncation{false};
    // A borrowed event can fence mutations until the actual child exits.
    // Duplicate it under the inheritance gate with only SYNCHRONIZE access.
    HANDLE lifetime_event{nullptr};
    DWORD termination_wait_ms{2000};
    // Positive values preserve a fixed wall-clock budget for output and
    // a separate grace period for natural exit. Late output is never proof.
    std::chrono::milliseconds natural_exit_grace{0};
    bool abandon_on_interrupt{false};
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
    bool pipe_setup_failed{false};
    bool input_setup_failed{false};
    bool handle_restriction_failed{false};
    bool exit_observed{false};
    bool stdout_eof{false};

    [[nodiscard]] bool ok() const noexcept {
        return !launch_failed && !timed_out && !cancelled && !truncated && !win32_error && exit_code == 0;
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

} // namespace detail

// Long-lived companion with one merged byte stream. The caller owns the
// deadline, polls output on one coordinator, and retains the actual process
// handle until exit. Neither a PID nor a pipe name is used to reopen it.
struct MergedChild final {
    UniqueHandle process;
    child_pipe_iocp::Pump output;
    DWORD pid{};
    enum class Launch { Started, Busy, Failed };

    [[nodiscard]] Launch launch(std::filesystem::path const& exe,
                                std::wstring& command, std::vector<wchar_t>& env,
                                HANDLE job) {
        struct Wipe {
            std::vector<wchar_t>& block;
            ~Wipe() { detail::secure_wipe_buffer(block); }
        } wipe{env};
        if (process || !exe.is_absolute() || command.empty() || env.size() < 2 ||
            env.back() || env[env.size() - 2]) return Launch::Failed;
        auto directory = exe.parent_path();
        std::unique_lock gate(managed_picker_inheritance::process_window(), std::try_to_lock);
        if (!gate.owns_lock()) return Launch::Busy;
        // Both inheritable ends must close before the gate on every path.
        UniqueHandle writer;
        if (!output.open(child_pipe_iocp::Stream::Out, writer.put())) return Launch::Failed;
        SECURITY_ATTRIBUTES attrs{sizeof attrs, nullptr, TRUE};
        UniqueHandle input(::CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                        &attrs, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
        if (!input) return Launch::Failed;
        std::array<HANDLE, 2> inherited{input.get(), writer.get()};
        detail::ProcThreadAttrListGuard list;
        if (!list.init_handle_list(std::span<HANDLE>(inherited))) return Launch::Failed;
        STARTUPINFOEXW info{};
        info.StartupInfo.cb = sizeof info;
        info.StartupInfo.dwFlags = STARTF_USESTDHANDLES | STARTF_FORCEOFFFEEDBACK;
        info.StartupInfo.hStdInput = input.get();
        info.StartupInfo.hStdOutput = info.StartupInfo.hStdError = writer.get();
        info.lpAttributeList = list.list;
        PROCESS_INFORMATION pi{};
        if (!::CreateProcessW(exe.c_str(), command.data(), nullptr, nullptr, TRUE,
                CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT | EXTENDED_STARTUPINFO_PRESENT,
                env.data(), directory.c_str(), &info.StartupInfo, &pi)) return Launch::Failed;
        process.reset(pi.hProcess);
        pid = pi.dwProcessId;
        ::CloseHandle(pi.hThread);
        if (job) (void)::AssignProcessToJobObject(job, process.get());
        return Launch::Started;
    }
};

// Consumes a materialized child environment. Never fall back to the parent's
// environment if a caller passes an empty or unterminated block.
[[nodiscard]] inline RunResult run_process(
    std::filesystem::path const& exe,
    std::wstring_view args,
    std::vector<wchar_t>& env_copy,
    RunOptions const& opts = {}) {
    struct WipeEnvironment {
        std::vector<wchar_t>& block;
        ~WipeEnvironment() { detail::secure_wipe_buffer(block); }
    } wipe{env_copy};
    RunResult result{};
    if (env_copy.size() < 2 || env_copy.back() || env_copy[env_copy.size() - 2]) {
        result.launch_failed = true;
        result.win32_error = ERROR_BAD_ENVIRONMENT;
        return result;
    }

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

    using child_pipe_iocp::Stream;
    child_pipe_iocp::Pump pump;
    auto inheritance = managed_picker_inheritance::enter();
    UniqueHandle stdout_write;
    if (!pump.open(Stream::Out, stdout_write.put())) {
        result.pipe_setup_failed = result.launch_failed = true;
        result.win32_error = ::GetLastError();
        return result;
    }

    UniqueHandle stderr_write;
    UniqueHandle nul_err;
    HANDLE child_stderr = stdout_write.get();

    if (opts.stderr_mode == StderrMode::SeparatePipe) {
        if (!pump.open(Stream::Err, stderr_write.put())) {
            result.pipe_setup_failed = result.launch_failed = true;
            result.win32_error = ::GetLastError();
            return result;
        }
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
            result.pipe_setup_failed = result.launch_failed = true;
            result.win32_error = ::GetLastError();
            return result;
        }
        child_stderr = nul_err.get();
    }

    UniqueHandle stdin_read;
    UniqueHandle nul_in;
    HANDLE child_stdin = nullptr;

    if (!opts.stdin_utf8.empty()) {
        const DWORD pipe_hint = static_cast<DWORD>(
            (std::clamp)(opts.stdin_utf8.size() + 64, std::size_t{4096}, std::size_t{65536}));
        if (!pump.open(Stream::In, stdin_read.put(), pipe_hint)) {
            result.pipe_setup_failed = result.launch_failed = true;
            result.win32_error = ::GetLastError();
            return result;
        }
        child_stdin = stdin_read.get();
    } else if (!opts.null_stdin) {
        nul_in.reset(::CreateFileW(
            L"NUL",
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            &inheritable_sa,
            OPEN_EXISTING,
            0,
            nullptr));
        if (!nul_in) {
            result.input_setup_failed = true;
            result.pipe_setup_failed = result.launch_failed = true;
            result.win32_error = ::GetLastError();
            return result;
        }
        child_stdin = nul_in.get();
    }

    // Build deduplicated handle list for PROC_THREAD_ATTRIBUTE_HANDLE_LIST.
    UniqueHandle lifetime;
    if (opts.lifetime_event) {
        if (!opts.use_proc_thread_attr_handle_list || !UniqueHandle::is_valid(opts.lifetime_event)) {
            result.launch_failed = result.handle_restriction_failed = true;
            result.win32_error = ERROR_INVALID_PARAMETER;
            return result;
        }
        if (!::DuplicateHandle(::GetCurrentProcess(), opts.lifetime_event,
                               ::GetCurrentProcess(), lifetime.put(), SYNCHRONIZE, TRUE, 0)) {
            result.win32_error = ::GetLastError();
            result.launch_failed = result.handle_restriction_failed = true;
            return result;
        }
    }
    std::array<HANDLE, 4> inherit_handles{};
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
    add_unique_handle(lifetime.get());

    STARTUPINFOEXW siex{};
    siex.StartupInfo.cb = sizeof(STARTUPINFOW);
    siex.StartupInfo.dwFlags = STARTF_USESTDHANDLES | STARTF_FORCEOFFFEEDBACK;
    siex.StartupInfo.hStdInput = child_stdin;
    siex.StartupInfo.hStdOutput = stdout_write.get();
    siex.StartupInfo.hStdError = child_stderr;

    DWORD creation_flags = opts.creation_flags | CREATE_UNICODE_ENVIRONMENT;
    detail::ProcThreadAttrListGuard attr_guard;
    if (opts.use_proc_thread_attr_handle_list && inherit_count > 0) {
        if (!attr_guard.init_handle_list(std::span<HANDLE>(inherit_handles.data(), inherit_count))) {
            result.win32_error = ::GetLastError();
            result.handle_restriction_failed = result.launch_failed = true;
            return result;
        }
        siex.StartupInfo.cb = sizeof(STARTUPINFOEXW);
        siex.lpAttributeList = attr_guard.list;
        creation_flags |= EXTENDED_STARTUPINFO_PRESENT;
    }

    wchar_t const* cwd = opts.working_directory.empty() ? nullptr : opts.working_directory.c_str();

    PROCESS_INFORMATION pi{};
    if (opts.cancel_flag && opts.cancel_flag->load(std::memory_order_acquire)) {
        result.cancelled = true;
        return result;
    }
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
    lifetime.reset();
    inheritance.unlock();

    if (!created) {
        result.launch_failed = true;
        result.win32_error = create_err;
        return result;
    }

    UniqueHandle proc_handle(pi.hProcess);
    UniqueHandle thread_handle(pi.hThread);
    thread_handle.reset();

    // One operation per active stream. Borrow stdin only while this invocation
    // owns the pump, including cancellation and completion reaping.
    using Clock = std::chrono::steady_clock;
    auto deadline = opts.timeout.count() > 0
        ? Clock::now() + opts.timeout : Clock::time_point::max();
    const auto output_deadline = deadline;
    bool child_exited = false;
    bool output_closed = false;
    auto consume = [&](Stream lane, std::string_view bytes) {
        if (lane == Stream::In) return;
        auto& sink = lane == Stream::Out ? result.stdout_bytes : result.stderr_bytes;
        auto limit = lane == Stream::Out ? opts.max_stdout_bytes : opts.max_stderr_bytes;
        auto keep = (std::min)(bytes.size(), limit - sink.size());
        sink.append(bytes.data(), keep);
        if (keep != bytes.size() && (lane != Stream::Err || !opts.allow_stderr_truncation))
            result.truncated = true;
    };
    bool leave_running = false;
    auto stop = [&](DWORD reason) {
        if (!child_exited && !opts.terminate_on_interrupt) {
            leave_running = true;
            return;
        }
        if (!child_exited) {
            ::TerminateProcess(proc_handle.get(), reason);
            ::WaitForSingleObject(proc_handle.get(), opts.termination_wait_ms);
            child_exited = true;
        }
        deadline = Clock::now() + opts.post_exit_drain_limit;
    };
    if (!pump.start(opts.stdin_utf8)) {
        for (auto lane : {Stream::In, Stream::Out, Stream::Err}) {
            if (auto error = pump.status(lane).error) {
                result.win32_error = error;
                break;
            }
        }
        if (!result.win32_error) result.win32_error = ERROR_READ_FAULT;
        stop(result.win32_error);
    }
    while (!leave_running) {
        if (opts.abandon_on_interrupt && !opts.terminate_on_interrupt && result.truncated) {
            pump.cancel_and_drain();
            return result;
        }
        const auto now = Clock::now();
        if (!child_exited) {
            DWORD state = ::WaitForSingleObject(proc_handle.get(), 0);
            if (state == WAIT_OBJECT_0) {
                child_exited = true;
                deadline = now + opts.post_exit_drain_limit;
            } else if (state == WAIT_FAILED) {
                result.win32_error = ::GetLastError();
                stop(result.win32_error);
            }
        }
        for (auto stream : {Stream::In, Stream::Out, Stream::Err}) {
            const DWORD error = pump.status(stream).error;
            if (error && !result.win32_error) {
                result.win32_error = error;
                if (!child_exited) stop(error);
            }
        }
        if (leave_running || (child_exited && pump.done())) break;
        if (!child_exited && !output_closed && opts.after_eof_timeout.count() > 0 &&
            pump.status(Stream::Out).eof &&
            (opts.stderr_mode != StderrMode::SeparatePipe || pump.status(Stream::Err).eof)) {
            output_closed = true;
            deadline = now + opts.after_eof_timeout;
        }
        // Check the deadline even under continuous stdout/stderr traffic.
        if (!result.cancelled && !result.timed_out && opts.cancel_flag &&
            opts.cancel_flag->load(std::memory_order_acquire)) {
            result.cancelled = true;
            if (!child_exited) stop(ERROR_CANCELLED);
        } else if (now >= deadline) {
            if (child_exited) {
                result.truncated = true;
                if (!result.win32_error) result.win32_error = ERROR_TIMEOUT;
                break;
            }
            result.timed_out = true;
            stop(ERROR_TIMEOUT);
        }
        if (leave_running) break;
        auto remaining = std::chrono::ceil<std::chrono::milliseconds>(deadline - Clock::now());
        DWORD ms = static_cast<DWORD>((std::clamp<long long>)(remaining.count(), 0, 10));
        if (!pump.done()) {
            (void)pump.poll(ms, consume);
        } else if (!child_exited) {
            ::WaitForSingleObject(proc_handle.get(), ms);
        }
    }
    if (leave_running) {
        // Continue draining for a bounded grace period. Never accept late bytes
        // as proof of success or assume that the writer exited.
        if (opts.abandon_on_interrupt) {
            pump.cancel_and_drain();
            return result;
        }
        const auto until = opts.natural_exit_grace.count() > 0 && output_deadline != Clock::time_point::max()
            ? output_deadline + opts.natural_exit_grace : Clock::now() + std::chrono::seconds{2};
        while (Clock::now() < until && ::WaitForSingleObject(proc_handle.get(), 0) == WAIT_TIMEOUT) {
            const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(until - Clock::now());
            if (left.count() <= 0) break;
            const auto slice = static_cast<DWORD>((std::min<long long>)(left.count(), 10));
            if (pump.done()) ::WaitForSingleObject(proc_handle.get(), slice);
            else (void)pump.poll(slice, [](Stream, std::string_view) noexcept {});
        }
        pump.cancel_and_drain();
        result.exit_observed = ::WaitForSingleObject(proc_handle.get(), 0) == WAIT_OBJECT_0;
        if (!::GetExitCodeProcess(proc_handle.get(), &result.exit_code)) result.exit_code = 1;
        return result;
    }
    pump.cancel_and_drain();

    result.exit_observed = ::WaitForSingleObject(proc_handle.get(), 0) == WAIT_OBJECT_0;
    result.stdout_eof = pump.status(Stream::Out).eof;
    if ((opts.abandon_on_interrupt || opts.natural_exit_grace.count() > 0) && Clock::now() >= output_deadline)
        result.timed_out = true;
    DWORD code = 1;
    if (::GetExitCodeProcess(proc_handle.get(), &code)) {
        result.exit_code = code;
    } else {
        result.win32_error = ::GetLastError();
    }
    return result;
}

[[nodiscard]] inline RunResult run_process(
    std::filesystem::path const& exe,
    std::wstring_view args,
    SanitizedEnvBlock& env,
    RunOptions const& opts = {}) {
    if (opts.cancel_flag && opts.cancel_flag->load(std::memory_order_acquire)) {
        RunResult result{};
        result.cancelled = true;
        return result;
    }
    auto block = env.materialize();
    return run_process(exe, args, block, opts);
}

} // namespace process_runner

#endif // CLOUDSYNC_PROCESS_RUNNER_H
