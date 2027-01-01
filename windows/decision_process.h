#pragma once
// One admitted invocation. No retry or CLI fallback after a transport failure.
#include "process_runner.h"
#include "desktop_ipc.h"

namespace decision_process {

// This allowlist is deliberately narrower than the general desktop runner's.
// Borrow views only while building a single sorted, double-NUL-terminated block.
class Environment {
    struct Entry { std::wstring_view key, value; };
public:
    std::vector<wchar_t> block;
    explicit Environment(std::vector<wchar_t> ordinary, std::wstring_view credential = {},
                         std::wstring_view master = {}) {
        struct Clear {
            std::vector<wchar_t>& bytes;
            ~Clear() { process_runner::detail::secure_wipe_buffer(bytes); }
        } clear{ordinary};
        if (ordinary.size() < 2 || ordinary.back() != 0 || ordinary[ordinary.size()-2] != 0 ||
            credential.find(L'\0') != credential.npos || master.find(L'\0') != master.npos)
            return; // empty block fails closed in run_process
        constexpr std::wstring_view allowed[] = {
            L"SystemRoot", L"WINDIR", L"PATH", L"TEMP", L"TMP", L"USERPROFILE",
            L"LOCALAPPDATA", L"APPDATA", L"PROGRAMDATA", L"SystemDrive", L"HOMEDRIVE", L"HOMEPATH"
        };
        std::vector<Entry> entries;
        for (auto p = ordinary.data(); p && *p; p += std::wcslen(p) + 1) {
            const std::wstring_view row(p);
            const auto sep = row.find(L'=');
            if (sep == row.npos) continue;
            const auto key = row.substr(0, sep);
            for (auto name : allowed) {
                if (process_runner::detail::ascii_iequals(key, name)) {
                    entries.push_back({key, row.substr(sep + 1)});
                    break;
                }
            }
        }
        if (!credential.empty()) entries.push_back({L"CLOUDSYNC_JOINT_V3_CREDENTIAL", credential});
        if (!master.empty()) entries.push_back({L"CLOUDSYNC_MANAGED_MASTER", master});
        std::sort(entries.begin(), entries.end(), [](Entry a, Entry b) {
            return process_runner::detail::env_name_less(a.key, b.key);
        });
        std::size_t count = 2;
        for (auto e : entries) count += e.key.size() + e.value.size() + 2;
        block.reserve(count);
        for (auto e : entries) {
            block.insert(block.end(), e.key.begin(), e.key.end());
            block.push_back(L'=');
            block.insert(block.end(), e.value.begin(), e.value.end());
            block.push_back(0);
        }
        if (block.empty()) block.push_back(0);
        block.push_back(0);
    }
    Environment(Environment const&) = delete;
    Environment& operator=(Environment const&) = delete;
    ~Environment() { process_runner::detail::secure_wipe_buffer(block); }
};

// Only a complete, naturally exited command can provide a receipt. Never
// parse stderr as JSON or surface arbitrary command output as a diagnostic.
class Capture {
public:
    process_runner::RunResult result;
    bool const readOnly;
    Capture(std::filesystem::path const& exe, std::wstring_view args, Environment& env,
            DWORD timeoutMs, std::size_t limit, bool isReadOnly,
            std::atomic<bool> const* cancel) : readOnly(isReadOnly) {
        desktop_ipc::external_command_gate admission;
        if (!admission || !timeoutMs || args.find(L'\0') != args.npos) {
            result.launch_failed = true;
            result.win32_error = !admission ? ERROR_BUSY : ERROR_INVALID_PARAMETER;
            return;
        }
        process_runner::RunOptions opts;
        opts.working_directory = exe.parent_path();
        opts.timeout = std::chrono::milliseconds{timeoutMs};
        opts.cancel_flag = cancel;
        opts.terminate_on_interrupt = readOnly;
        opts.stderr_mode = process_runner::StderrMode::SeparatePipe;
        opts.max_stdout_bytes = limit;
        opts.max_stderr_bytes = limit;
        opts.use_proc_thread_attr_handle_list = true;
        opts.null_stdin = false; // NUL, not an inherited interactive input
        result = process_runner::run_process(exe, args, env.block, opts);
        // Preserve the original combined cap even with independent IOCP lanes.
        if (result.stdout_bytes.size() + result.stderr_bytes.size() > limit)
            result.truncated = true;
    }
    Capture(Capture const&) = delete;
    Capture& operator=(Capture const&) = delete;
    ~Capture() {
        for (auto* stream : {&result.stdout_bytes, &result.stderr_bytes})
            if (!stream->empty()) ::SecureZeroMemory(stream->data(), stream->size());
    }
    // Empty means no recorded transport error, not command success. The caller
    // still qualifies natural exit, exit status, and the operation-specific
    // receipt. An interrupted mutation must remain uncertain, not be replayed.
    std::wstring transport_error() const {
        if (result.launch_failed) {
            if (result.input_setup_failed) return L"nul-input-failed";
            if (result.handle_restriction_failed) return L"attr-init-failed";
            if (result.pipe_setup_failed) return L"pipe-failed";
            return L"child-spawn-" + std::to_wstring(result.win32_error);
        }
        if (!readOnly && (result.cancelled || result.timed_out || result.win32_error || result.truncated))
            return L"mutation-uncertain";
        if (result.cancelled) return L"child-cancelled";
        if (result.timed_out) return L"child-timeout";
        if (result.win32_error) return L"pipe-read-failed";
        if (result.truncated) return L"output-too-large";
        return {};
    }
};
} // namespace decision_process
