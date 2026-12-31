// Pure C++20 unit test suite for CloudSync shared Windows infrastructure:
//   - windows/process_runner.h
//   - windows/provider_registry.h
//   - windows/ui_guards.h
//   - windows/binary_event_pipe.h
//
// Compile with MSVC x64:
//   cl /nologo /std:c++20 /EHsc /utf-8 /W4 /WX windows\shared_infra_test.cpp /link bcrypt.lib advapi32.lib shell32.lib
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include "process_runner.h"
#include "child_pipe_iocp.h"
#include "provider_registry.h"
#include "ui_guards.h"
#include "binary_event_pipe.h"

#include <shellapi.h>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <iostream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace {

int g_checks = 0;
int g_failures = 0;

void check_impl(bool cond, char const* expr, int line) {
    ++g_checks;
    if (!cond) {
        ++g_failures;
        std::cerr << "FAIL [line " << line << "]: " << expr << "\n";
    }
}

#define CHECK(expr) check_impl(static_cast<bool>(expr), #expr, __LINE__)

std::filesystem::path current_exe_path() {
    wchar_t buf[32768]{};
    DWORD n = ::GetModuleFileNameW(nullptr, buf, static_cast<DWORD>(std::size(buf)));
    if (n == 0 || n >= std::size(buf)) {
        return {};
    }
    return std::filesystem::path(std::wstring_view(buf, n));
}

// ============================================================================
// Subprocess helper modes invoked by process_runner tests
// ============================================================================

void write_all_handle(HANDLE h, std::string_view data) {
    std::size_t off = 0;
    while (off < data.size()) {
        DWORD chunk = static_cast<DWORD>((std::min)(data.size() - off, std::size_t{32768}));
        DWORD written = 0;
        if (!::WriteFile(h, data.data() + off, chunk, &written, nullptr) || written == 0) {
            break;
        }
        off += written;
    }
}

int run_helper_mode(int argc, wchar_t** argv) {
    if (argc < 3) {
        return 99;
    }
    std::wstring_view mode(argv[2]);
    HANDLE h_out = ::GetStdHandle(STD_OUTPUT_HANDLE);
    HANDLE h_err = ::GetStdHandle(STD_ERROR_HANDLE);
    HANDLE h_in = ::GetStdHandle(STD_INPUT_HANDLE);

    if (mode == L"split-streams") {
        write_all_handle(h_out, "OUT:line1\nOUT:line2\n");
        write_all_handle(h_err, "ERR:warn1\nERR:warn2\n");
        return 42;
    }
    if (mode == L"fast-exit") {
        std::string big_out(128u * 1024u, 'A');
        big_out.replace(0, 5, "HEAD:");
        big_out.replace(big_out.size() - 5, 5, ":TAIL");
        std::string big_err(32u * 1024u, 'E');
        big_err.replace(0, 4, "EHD:");
        big_err.replace(big_err.size() - 4, 4, ":ETL");
        write_all_handle(h_out, big_out);
        write_all_handle(h_err, big_err);
        ::ExitProcess(0);
    }
    if (mode == L"sleep") {
        ::Sleep(30000);
        return 0;
    }
    if (mode == L"echo-env") {
        auto read_var = [](wchar_t const* name) -> std::string {
            wchar_t val[1024]{};
            DWORD n = ::GetEnvironmentVariableW(name, val, static_cast<DWORD>(std::size(val)));
            if (n == 0) return "<MISSING>";
            std::string out;
            for (DWORD i = 0; i < n; ++i) {
                out.push_back(static_cast<char>(val[i] & 0x7F));
            }
            return out;
        };
        std::string report =
            "LEAK=" + read_var(L"CLOUDSYNC_TEST_LEAKED_SECRET") + "\n" +
            "OVERRIDE=" + read_var(L"CLOUDSYNC_TEST_OVERRIDE_SECRET") + "\n" +
            "SYSROOT=" + (read_var(L"SYSTEMROOT") != "<MISSING>" ? "PRESENT" : "MISSING") + "\n";
        write_all_handle(h_out, report);
        return 0;
    }
    if (mode == L"echo-stdin" || mode == L"duplex") {
        char buf[4096];
        DWORD got = 0;
        while (::ReadFile(h_in, buf, sizeof(buf), &got, nullptr) && got > 0) {
            write_all_handle(h_out, std::string_view(buf, got));
            if (mode == L"duplex") {
                for (DWORD i = 0; i < got; ++i) buf[i] = static_cast<char>(buf[i] ^ 0x20);
                write_all_handle(h_err, std::string_view(buf, got));
            }
        }
        return 0;
    }
    if (mode == L"flood") {
        std::string chunk(8192, 'X');
        for (int i = 0; i < 8; ++i) {
            write_all_handle(h_out, chunk);
        }
        return 0;
    }
    return 98;
}

// ============================================================================
// 1. process_runner.h tests
// ============================================================================

void test_process_runner_quoting() {
    using namespace process_runner;

    CHECK(quote_windows_arg(L"") == L"\"\"");
    CHECK(quote_windows_arg(L"plain") == L"plain");
    CHECK(quote_windows_arg(L"C:\\Users\\Alice\\file.txt") == L"C:\\Users\\Alice\\file.txt");
    CHECK(quote_windows_arg(L"hello world") == L"\"hello world\"");
    CHECK(quote_windows_arg(L"a\tb") == L"\"a\tb\"");
    CHECK(quote_windows_arg(L"C:\\Program Files\\CloudSync\\") == L"\"C:\\Program Files\\CloudSync\\\\\"");
    CHECK(quote_windows_arg(L"say \"hi\"") == L"\"say \\\"hi\\\"\"");
    CHECK(quote_windows_arg(L"a\\\"b\\\\") == L"\"a\\\\\\\"b\\\\\\\\\"");

    // Roundtrip tricky cases through the real Win32 CommandLineToArgvW parser.
    const std::vector<std::wstring> tricky = {
        L"",
        L"simple",
        L"with spaces",
        L"with\ttab",
        L"trailing\\slash\\",
        L"trailing space \\\\",
        L"embedded \"quotes\" here",
        L"mixed\\\"slashes\\\\\"and\\\\",
        L"\"",
        L"\\\\\"\\\\",
        L"中文 路径\\测试\\",
    };

    const std::filesystem::path fake_exe = L"C:\\Program Files\\CloudSync\\cloudsync.exe";
    const std::wstring cmdline = build_command_line(fake_exe, tricky);

    int parsed_argc = 0;
    LPWSTR* parsed_argv = ::CommandLineToArgvW(cmdline.c_str(), &parsed_argc);
    CHECK(parsed_argv != nullptr);
    if (parsed_argv) {
        CHECK(static_cast<std::size_t>(parsed_argc) == tricky.size() + 1);
        if (static_cast<std::size_t>(parsed_argc) == tricky.size() + 1) {
            CHECK(std::wstring_view(parsed_argv[0]) == fake_exe.wstring());
            for (std::size_t i = 0; i < tricky.size(); ++i) {
                CHECK(std::wstring_view(parsed_argv[i + 1]) == tricky[i]);
            }
        }
        ::LocalFree(parsed_argv);
    }

    // Verify span overload produces identical output.
    std::vector<std::wstring_view> views;
    views.reserve(tricky.size());
    for (auto const& s : tricky) views.push_back(s);
    CHECK(build_command_line(fake_exe, std::span<std::wstring_view const>(views)) == cmdline);
}

void test_process_runner_unique_handle_and_env_wipe() {
    using namespace process_runner;

    // UniqueHandle move semantics and INVALID_HANDLE_VALUE handling.
    UniqueHandle invalid_h(INVALID_HANDLE_VALUE);
    CHECK(!invalid_h);
    HANDLE raw_evt = ::CreateEventW(nullptr, TRUE, FALSE, nullptr);
    CHECK(raw_evt != nullptr);
    UniqueHandle h1(raw_evt);
    CHECK(static_cast<bool>(h1));
    CHECK(h1.get() == raw_evt);
    UniqueHandle h2(std::move(h1));
    CHECK(!h1);
    CHECK(h2.get() == raw_evt);
    h2.reset();
    CHECK(!h2);

    // SanitizedEnvBlock allowlist + secret zeroing on wipe().
    ::SetEnvironmentVariableW(L"CLOUDSYNC_TEST_LEAKED_SECRET", L"super-secret-do-not-leak");
    auto env = SanitizedEnvBlock::from_current_process_allowlist();
    CHECK(env.contains(L"SYSTEMROOT"));
    CHECK(!env.contains(L"CLOUDSYNC_TEST_LEAKED_SECRET"));

    CHECK(!env.set(L"", L"x"));
    CHECK(!env.set(L"BAD=NAME", L"x"));
    CHECK(env.set(L"CLOUDSYNC_TEST_OVERRIDE_SECRET", L"ephemeral-token-987654321"));
    CHECK(env.get(L"cloudsync_test_override_secret") == L"ephemeral-token-987654321");

    auto& mat = env.materialize();
    CHECK(mat.size() >= 2);
    CHECK(mat[mat.size() - 1] == L'\0');
    CHECK(mat[mat.size() - 2] == L'\0');

    // Verify secret is present in materialized block before wipe, then zeroed in-place on wipe().
    wchar_t const* raw_ptr = mat.data();
    const std::size_t raw_len = mat.size();
    bool found_before = false;
    std::wstring_view needle = L"ephemeral-token-987654321";
    for (std::size_t i = 0; i + needle.size() <= raw_len; ++i) {
        if (std::wstring_view(raw_ptr + i, needle.size()) == needle) {
            found_before = true;
            break;
        }
    }
    CHECK(found_before);

    env.wipe();
    CHECK(env.empty());
    CHECK(!env.contains(L"CLOUDSYNC_TEST_OVERRIDE_SECRET"));
    CHECK(env.materialized_span().empty());

    // std::vector::clear() preserves capacity; verify SecureZeroMemory wiped the bytes.
    bool all_zero_after_wipe = true;
    for (std::size_t i = 0; i < raw_len; ++i) {
        if (raw_ptr[i] != L'\0') {
            all_zero_after_wipe = false;
            break;
        }
    }
    CHECK(all_zero_after_wipe);
    ::SetEnvironmentVariableW(L"CLOUDSYNC_TEST_LEAKED_SECRET", nullptr);
}

void test_process_runner_execution() {
    using namespace process_runner;
    const auto self_exe = current_exe_path();
    CHECK(!self_exe.empty());

    // 1. SeparatePipe stdout/stderr + custom exit code
    {
        auto env = SanitizedEnvBlock::from_current_process_allowlist();
        RunOptions opts{};
        opts.stderr_mode = StderrMode::SeparatePipe;
        auto res = run_process(self_exe, L"--helper split-streams", env, opts);
        CHECK(!res.launch_failed);
        CHECK(!res.timed_out);
        CHECK(!res.cancelled);
        CHECK(!res.truncated);
        CHECK(res.exit_code == 42);
        CHECK(res.stdout_bytes == "OUT:line1\nOUT:line2\n");
        CHECK(res.stderr_bytes == "ERR:warn1\nERR:warn2\n");
    }

    // 2. SinkToNul discards stderr
    {
        auto env = SanitizedEnvBlock::from_current_process_allowlist();
        RunOptions opts{};
        opts.stderr_mode = StderrMode::SinkToNul;
        auto res = run_process(self_exe, L"--helper split-streams", env, opts);
        CHECK(!res.launch_failed);
        CHECK(res.exit_code == 42);
        CHECK(res.stdout_bytes == "OUT:line1\nOUT:line2\n");
        CHECK(res.stderr_bytes.empty());
    }

    // 3. MergeWithStdout merges both streams
    {
        auto env = SanitizedEnvBlock::from_current_process_allowlist();
        RunOptions opts{};
        opts.stderr_mode = StderrMode::MergeWithStdout;
        auto res = run_process(self_exe, L"--helper split-streams", env, opts);
        CHECK(!res.launch_failed);
        CHECK(res.exit_code == 42);
        CHECK(res.stdout_bytes.find("OUT:line1\n") != std::string::npos);
        CHECK(res.stdout_bytes.find("ERR:warn2\n") != std::string::npos);
        CHECK(res.stderr_bytes.empty());
    }

    // 4. Fast-exit full drain (128 KiB stdout + 32 KiB stderr before immediate ExitProcess)
    {
        auto env = SanitizedEnvBlock::from_current_process_allowlist();
        RunOptions opts{};
        opts.stderr_mode = StderrMode::SeparatePipe;
        auto res = run_process(self_exe, L"--helper fast-exit", env, opts);
        CHECK(res.ok());
        CHECK(res.stdout_bytes.size() == 128u * 1024u);
        CHECK(res.stdout_bytes.starts_with("HEAD:"));
        CHECK(res.stdout_bytes.ends_with(":TAIL"));
        CHECK(res.stderr_bytes.size() == 32u * 1024u);
        CHECK(res.stderr_bytes.starts_with("EHD:"));
        CHECK(res.stderr_bytes.ends_with(":ETL"));
    }

    // 5. Timeout enforcement
    {
        auto env = SanitizedEnvBlock::from_current_process_allowlist();
        RunOptions opts{};
        opts.timeout = std::chrono::milliseconds(200);
        const auto t0 = std::chrono::steady_clock::now();
        auto res = run_process(self_exe, L"--helper sleep", env, opts);
        const auto elapsed = std::chrono::steady_clock::now() - t0;
        CHECK(!res.launch_failed);
        CHECK(res.timed_out);
        CHECK(!res.cancelled);
        CHECK(elapsed < std::chrono::seconds(5));
    }

    // 6. Cooperative cancellation via cancel_flag
    {
        auto env = SanitizedEnvBlock::from_current_process_allowlist();
        std::atomic<bool> cancel{false};
        std::thread canceller([&]() {
            ::Sleep(150);
            cancel.store(true, std::memory_order_release);
        });
        RunOptions opts{};
        opts.timeout = std::chrono::seconds(10);
        opts.cancel_flag = &cancel;
        const auto t0 = std::chrono::steady_clock::now();
        auto res = run_process(self_exe, L"--helper sleep", env, opts);
        const auto elapsed = std::chrono::steady_clock::now() - t0;
        canceller.join();
        CHECK(!res.launch_failed);
        CHECK(res.cancelled);
        CHECK(!res.timed_out);
        CHECK(elapsed < std::chrono::seconds(5));
    }

    // 7. End-to-end SanitizedEnvBlock isolation in child process
    {
        ::SetEnvironmentVariableW(L"CLOUDSYNC_TEST_LEAKED_SECRET", L"leaked-parent-val");
        auto env = SanitizedEnvBlock::from_current_process_allowlist();
        env.set(L"CLOUDSYNC_TEST_OVERRIDE_SECRET", L"explicit-child-val");
        auto res = run_process(self_exe, L"--helper echo-env", env);
        ::SetEnvironmentVariableW(L"CLOUDSYNC_TEST_LEAKED_SECRET", nullptr);
        CHECK(res.ok());
        CHECK(res.stdout_bytes.find("LEAK=<MISSING>\n") != std::string::npos);
        CHECK(res.stdout_bytes.find("OVERRIDE=explicit-child-val\n") != std::string::npos);
        CHECK(res.stdout_bytes.find("SYSROOT=PRESENT\n") != std::string::npos);
    }

    // 8. stdin_utf8 piping
    {
        auto env = SanitizedEnvBlock::from_current_process_allowlist();
        RunOptions opts{};
        opts.stdin_utf8 = "hello-stdin-utf8-payload";
        auto res = run_process(self_exe, L"--helper echo-stdin", env, opts);
        CHECK(res.ok());
        CHECK(res.stdout_bytes == "hello-stdin-utf8-payload");
    }

    // 9. Output truncation caps bytes without deadlocking child
    {
        auto env = SanitizedEnvBlock::from_current_process_allowlist();
        RunOptions opts{};
        opts.max_stdout_bytes = 1024;
        auto res = run_process(self_exe, L"--helper flood", env, opts);
        CHECK(!res.launch_failed);
        CHECK(res.exit_code == 0);
        CHECK(res.truncated);
        CHECK(res.stdout_bytes.size() == 1024);
    }

    // 10. Non-existent executable reports launch_failed + win32_error
    {
        auto env = SanitizedEnvBlock::from_current_process_allowlist();
        auto res = run_process(L"C:\\__cloudsync_nonexistent_dir__\\missing.exe", L"", env);
        CHECK(res.launch_failed);
        CHECK(res.win32_error != ERROR_SUCCESS);
    }

    // Both child outputs must drain while the parent is still feeding stdin.
    // Distinct, ordered streams catch accidentally swapped or replayed chunks.
    {
        std::string input(1024u * 1024u + 17, 'A');
        for (std::size_t i = 0; i < input.size(); ++i)
            input[i] = static_cast<char>('A' + i % 26);
        auto env = SanitizedEnvBlock::from_current_process_allowlist();
        RunOptions opts{};
        opts.timeout = std::chrono::seconds(10);
        opts.stdin_utf8 = input;
        auto res = run_process(self_exe, L"--helper duplex", env, opts);
        CHECK(res.ok());
        CHECK(res.stdout_bytes == input);
        for (auto& byte : input) byte = static_cast<char>(byte ^ 0x20);
        CHECK(res.stderr_bytes == input);
    }
}

void test_child_pipe_lifetime() {
    using namespace child_pipe_iocp;
    const std::string input(128u * 1024u, 'x');
    DWORD before{}, after{};
    for (int round = 0; round < 8; ++round) {
        // Exclude first-use initialization of the Win32 security providers.
        if (round == 2) CHECK(::GetProcessHandleCount(::GetCurrentProcess(), &before));
        Pump pump;
        process_runner::UniqueHandle reader, writer;
        CHECK(pump.open(Stream::In, reader.put(), 4096, false));
        CHECK(pump.open(Stream::Out, writer.put(), 4096, false));
        if (!reader || !writer) return;
        DWORD flags{};
        CHECK(::GetHandleInformation(writer.get(), &flags));
        CHECK((flags & HANDLE_FLAG_INHERIT) == 0);
        CHECK(pump.start(input));
        const auto deadline = ::GetTickCount64() + 3000;
        if (round % 2 == 0) {
            // Both peers stay open and idle. Cancellation owns the pending
            // read and write even if a completion packet is already queued.
            if (round % 4 == 0) {
                while (!pump.try_cancel_and_drain() && ::GetTickCount64() < deadline)
                    ::Sleep(1);
            } else {
                pump.cancel_and_drain();
            }
            CHECK(pump.status(Stream::In).error == ERROR_OPERATION_ABORTED);
            CHECK(pump.status(Stream::Out).error == ERROR_OPERATION_ABORTED);
        } else {
            reader.reset();
            writer.reset();
            while (!pump.done() && ::GetTickCount64() < deadline)
                pump.poll(10, [](Stream, std::string_view) noexcept {});
            CHECK(pump.status(Stream::In).error == ERROR_BROKEN_PIPE);
            CHECK(!pump.status(Stream::In).eof);
            CHECK(pump.status(Stream::Out).eof && !pump.status(Stream::Out).error);
        }
        CHECK(pump.done());
        CHECK(::GetTickCount64() < deadline);
        pump.cancel_and_drain(); // idempotent after either terminal path
    }
    CHECK(::GetProcessHandleCount(::GetCurrentProcess(), &after));
    CHECK(after <= before + 1);
}

// ============================================================================
// 2. provider_registry.h tests
// ============================================================================

void test_provider_registry() {
    using namespace provider_registry;

    const auto providers = all_providers();
    CHECK(providers.size() == 6);

    // Persisted int hole at 4 and invalid bounds
    CHECK(!is_valid_persisted_int(-1));
    CHECK(!is_valid_persisted_int(4));
    CHECK(!is_valid_persisted_int(7));
    CHECK(!from_persisted_int(4).has_value());
    CHECK(!from_combo_index(-1).has_value());
    CHECK(!from_combo_index(6).has_value());
    CHECK(!from_backend_id(L"").has_value());
    CHECK(!from_backend_id(L"unknown").has_value());

    // Roundtrip every provider across persisted int, combo index, and backend id
    for (auto const& desc : providers) {
        const int persisted = static_cast<int>(desc.mode);
        CHECK(is_valid_persisted_int(persisted));
        CHECK(from_persisted_int(persisted) == desc.mode);
        CHECK(from_combo_index(desc.combo_index) == desc.mode);
        CHECK(from_backend_id(desc.backend_id) == desc.mode);
        CHECK(try_descriptor(desc.mode) == &desc);
        CHECK(descriptor(desc.mode).mode == desc.mode);
        CHECK(!desc.cli_subcommand.empty());
        CHECK(!desc.backend_id.empty());
        CHECK(!desc.display_name_en.empty());
        CHECK(!desc.display_name_zh.empty());
        CHECK(!desc.recycle_bin_en.empty());
        CHECK(!desc.recycle_bin_zh.empty());
    }

    // Specific mode capabilities & ordering invariants
    auto const& server = descriptor(WorkspaceMode::Server);
    CHECK(server.combo_index == 0 && server.wizard_card_order == 0);
    CHECK(!server.is_cloud_drive);
    CHECK(!server.uses_storage_json);
    CHECK(server.supports_cloud_files);
    CHECK(server.supports_detach);
    CHECK(server.supports_processor_policy);
    CHECK(server.cli_subcommand == L"client");

    auto const& direct = descriptor(WorkspaceMode::Direct);
    CHECK(direct.combo_index == 1 && direct.wizard_card_order == 1);
    CHECK(direct.uses_storage_json);
    CHECK(direct.deletion_propagation_opt_in);
    CHECK(!direct.supports_cloud_files);
    CHECK(direct.default_config_filename == L"storage.json");

    auto const& restic = descriptor(WorkspaceMode::Restic);
    CHECK(restic.combo_index == 2 && restic.wizard_card_order == 3);
    CHECK(restic.requires_restic_password);
    CHECK(restic.supports_cloud_files);
    CHECK(restic.supports_file_history);
    CHECK(!restic.supports_remote_quota);

    auto const& wps = descriptor(WorkspaceMode::Wps);
    CHECK(wps.combo_index == 3 && wps.wizard_card_order == 2);
    CHECK(!wps.is_cloud_drive);
    CHECK(wps.supports_cloud_files);
    CHECK(wps.supports_file_history);
    CHECK(wps.supports_web_portal);
    CHECK(wps.default_config_filename == L"wps.json");

    auto const& gdrive = descriptor(WorkspaceMode::GoogleDrive);
    CHECK(static_cast<int>(gdrive.mode) == 5);
    CHECK(gdrive.combo_index == 4 && gdrive.wizard_card_order == 4);
    CHECK(gdrive.is_cloud_drive);
    CHECK(!gdrive.deletion_propagation_opt_in);
    CHECK(gdrive.default_config_filename == L"google-drive.json");

    auto const& onedrive = descriptor(WorkspaceMode::OneDrive);
    CHECK(static_cast<int>(onedrive.mode) == 6);
    CHECK(onedrive.combo_index == 5 && onedrive.wizard_card_order == 5);
    CHECK(onedrive.is_cloud_drive);
    CHECK(!onedrive.deletion_propagation_opt_in);
    CHECK(onedrive.default_config_filename == L"onedrive.json");
}

// ============================================================================
// 3. ui_guards.h tests
// ============================================================================

void test_ui_guards() {
    using namespace ui_guards;

    // BoolScopeGuard normal acquisition, contention, move, and exception unwind
    bool modal = false;
    {
        BoolScopeGuard g1(modal);
        CHECK(g1.acquired());
        CHECK(static_cast<bool>(g1));
        CHECK(modal);

        BoolScopeGuard g2(modal);
        CHECK(!g2.acquired());
        CHECK(!static_cast<bool>(g2));

        BoolScopeGuard g3(std::move(g1));
        CHECK(!g1.acquired());
        CHECK(g3.acquired());
        CHECK(modal);
    }
    CHECK(!modal);

    // Exception safety
    try {
        BoolScopeGuard g(modal);
        CHECK(g.acquired());
        CHECK(modal);
        throw std::runtime_error("boom");
    } catch (std::runtime_error const&) {
    }
    CHECK(!modal);

    // GenerationGuard monotonic tokens and stale ticket rejection
    GenerationGuard gen;
    CHECK(!gen.is_current(0));
    const auto t1 = gen.current();
    CHECK(t1 >= 1);
    CHECK(gen.is_current(t1));

    const auto ticket1 = gen.next_ticket();
    CHECK(ticket1.value > t1);
    CHECK(!gen.is_current(t1));
    CHECK(ticket1.is_current());

    const auto ticket2 = gen.next_ticket();
    CHECK(ticket2.value > ticket1.value);
    CHECK(!ticket1.is_current());
    CHECK(ticket2.is_current());

    gen.invalidate();
    CHECK(!ticket2.is_current());

    // strip_verbatim_prefix
    CHECK(strip_verbatim_prefix(L"") == L"");
    CHECK(strip_verbatim_prefix(L"C:\\Users\\Alice\\Sync") == L"C:\\Users\\Alice\\Sync");
    CHECK(strip_verbatim_prefix(L"\\\\server\\share\\dir") == L"\\\\server\\share\\dir");
    CHECK(strip_verbatim_prefix(L"\\\\?\\C:\\Users\\Alice\\Sync") == L"C:\\Users\\Alice\\Sync");
    CHECK(strip_verbatim_prefix(L"\\\\?\\UNC\\server\\share\\dir") == L"\\\\server\\share\\dir");
    CHECK(strip_verbatim_prefix(L"\\\\?\\unc\\filesrv\\team") == L"\\\\filesrv\\team");

    // sanitize_ui_diagnostic & split_ui_diagnostic
    {
        const std::wstring raw =
            L"WPS 诊断：[wps/auth_401] 登录已过期，请重新登录。诊断代码：-2146762487\n"
            L"WPS 365 startup phase: auth-probe\n"
            L"Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.supersecret.sig\n"
            L"Cookie: wps_sid=SECRET_COOKIE_12345; csrf=abc\n"
            L"Query failed with access_token=MY_RAW_TOKEN&foo=bar";

        const auto split = split_ui_diagnostic(raw);
        const auto headline = sanitize_ui_diagnostic(raw);
        CHECK(headline == split.headline);

        // No secrets may survive in either headline or technical detail
        CHECK(split.headline.find(L"eyJhbGciOiJIUzI1NiJ9") == std::wstring::npos);
        CHECK(split.headline.find(L"SECRET_COOKIE_12345") == std::wstring::npos);
        CHECK(split.headline.find(L"MY_RAW_TOKEN") == std::wstring::npos);
        CHECK(split.technical_detail.find(L"eyJhbGciOiJIUzI1NiJ9") == std::wstring::npos);
        CHECK(split.technical_detail.find(L"SECRET_COOKIE_12345") == std::wstring::npos);
        CHECK(split.technical_detail.find(L"MY_RAW_TOKEN") == std::wstring::npos);

        // Bracket stage/code and diagnostic tails removed from headline, kept in technical_detail
        CHECK(split.headline.find(L"[wps/auth_401]") == std::wstring::npos);
        CHECK(split.headline.find(L"诊断代码") == std::wstring::npos);
        CHECK(split.headline.find(L"WPS 365 startup phase") == std::wstring::npos);
        CHECK(split.headline.find(L"登录已过期，请重新登录。") != std::wstring::npos);

        CHECK(split.technical_detail.find(L"[wps/auth_401]") != std::wstring::npos);
        CHECK(split.technical_detail.find(L"诊断代码：-2146762487") != std::wstring::npos);
        CHECK(split.technical_detail.find(L"WPS 365 startup phase: auth-probe") != std::wstring::npos);
    }

    {
        const std::wstring raw_en =
            L"[sync/net-timeout] Connection failed using Bearer tok_live_99999. Diagnostic code: 12002";
        const auto headline = sanitize_ui_diagnostic(raw_en);
        CHECK(headline.find(L"tok_live_99999") == std::wstring::npos);
        CHECK(headline.find(L"[sync/net-timeout]") == std::wstring::npos);
        CHECK(headline.find(L"Diagnostic code:") == std::wstring::npos);
        CHECK(headline.find(L"Connection failed") != std::wstring::npos);
    }
}

// ============================================================================
// 4. binary_event_pipe.h tests
// ============================================================================

bool write_all_pipe_bytes(HANDLE pipe, std::span<std::uint8_t const> bytes) {
    std::size_t off = 0;
    while (off < bytes.size()) {
        DWORD written = 0;
        const DWORD chunk = static_cast<DWORD>((std::min)(bytes.size() - off, std::size_t{65536}));
        if (!::WriteFile(pipe, bytes.data() + off, chunk, &written, nullptr) || written == 0) {
            return false;
        }
        off += written;
    }
    return true;
}

void test_binary_event_pipe_reopen() {
    using namespace binary_event_pipe;
    BinaryEventPipeServer server;
    EventFrame frame{};
    CHECK(server.open());
    if (!server.is_open()) return;
    const auto name = server.pipe_name();
    CHECK(!server.poll_connect());
    CHECK(server.try_read_frame(frame) == ReadStatus::WaitingForClient);
    server.close(); // cancel a pending accept with no client
    CHECK(!server.is_open() && !server.is_connected());

    // Reuse the exact name to expose leaked handles and stale completions.
    for (int round = 0; round < 2; ++round) {
        CHECK(server.open(name));
        if (!server.is_open()) return;
        process_runner::UniqueHandle client(::CreateFileW(
            name.c_str(), GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr));
        CHECK(client);
        if (!client) return;
        const auto deadline = ::GetTickCount64() + 3000;
        while (!server.poll_connect() && ::GetTickCount64() < deadline) ::Sleep(1);
        CHECK(server.is_connected());
        if (!server.is_connected()) return;
        const auto start = ::GetTickCount64();
        for (int i = 0; i < 256; ++i) {
            const auto idle = server.try_read_frame(frame);
            CHECK(idle == ReadStatus::WouldBlock);
            if (idle != ReadStatus::WouldBlock) return;
        }
        CHECK(::GetTickCount64() - start < 1000);
        if (!round) {
            // Abandon a partial frame with a live writer and an outstanding read.
            const auto header = encode_header(EventKind::Transfer, 0, 100);
            CHECK(write_all_pipe_bytes(client.get(), header));
            CHECK(server.try_read_frame(frame) == ReadStatus::WouldBlock);
            server.close();
            CHECK(!server.is_open() && !server.is_connected());
            continue;
        }

        // One small write fits the inbound buffer. The first 256 frames must
        // stop at the caller's budget, even with EOF already queued.
        std::vector<std::uint8_t> bytes;
        for (int i = 0; i < 257; ++i) {
            std::vector<std::uint8_t> encoded;
            CHECK(encode_frame({1, EventKind::Activity, 0, std::to_string(i)}, encoded));
            bytes.insert(bytes.end(), encoded.begin(), encoded.end());
        }
        CHECK(write_all_pipe_bytes(client.get(), bytes));
        client.reset();
        std::vector<EventFrame> frames;
        const auto until = ::GetTickCount64() + 3000;
        ReadStatus status;
        do {
            status = server.drain_frames(frames, 256);
            if (status != ReadStatus::WouldBlock || !frames.empty()) break;
            ::Sleep(1);
        } while (::GetTickCount64() < until);
        CHECK(status == ReadStatus::FrameReady);
        CHECK(frames.size() == 256);
        do {
            status = server.drain_frames(frames, 256);
            if (status != ReadStatus::WouldBlock) break;
            ::Sleep(1);
        } while (::GetTickCount64() < until);
        CHECK(status == ReadStatus::EndOfStream);
        CHECK(frames.size() == 257);
        for (std::size_t i = 0; i < frames.size(); ++i) {
            CHECK(frames[i].kind == EventKind::Activity);
            CHECK(frames[i].payload_utf8 == std::to_string(i));
        }
        CHECK(server.protocol_error() == ProtocolErrorCode::None);
        server.close();
    }
}

void test_binary_event_pipe() {
    using namespace binary_event_pipe;

    // 1. Live named pipe roundtrip: multiple CSAE v1 frames + fragmented writes + clean EOF
    {
        BinaryEventPipeServer server;
        CHECK(server.open());
        CHECK(server.is_open());
        CHECK(server.pipe_name().starts_with(L"\\\\.\\pipe\\cloudsync-events-"));

        EventFrame dummy{};
        CHECK(server.try_read_frame(dummy) == ReadStatus::WaitingForClient);

        HANDLE client = ::CreateFileW(
            server.pipe_name().c_str(),
            GENERIC_WRITE,
            0,
            nullptr,
            OPEN_EXISTING,
            0,
            nullptr);
        CHECK(client != INVALID_HANDLE_VALUE);

        if (client != INVALID_HANDLE_VALUE) {
            // Wait briefly for overlapped connect event to signal.
            bool connected = false;
            for (int i = 0; i < 50 && !connected; ++i) {
                connected = server.poll_connect();
                if (!connected) ::Sleep(5);
            }
            CHECK(connected);
            CHECK(server.is_connected());

            const std::vector<EventFrame> expected = {
                EventFrame{1, EventKind::SyncLifecycle, 0, R"({"phase":"starting","workspace":"default"})"},
                EventFrame{1, EventKind::Transfer, 0x0003, R"({"path":"docs/report.pdf","bytes":4096})"},
                EventFrame{1, EventKind::Activity, 0, R"({"op":"upload","ok":true})"},
                EventFrame{1, EventKind::SyncSummary, 0, R"({"uploaded":3,"downloaded":1})"},
                EventFrame{1, EventKind::SyncError, 1, R"({"code":"net_timeout","retryable":true})"},
                EventFrame{1, EventKind::ProviderNotice, 0, R"({"provider":"onedrive","note":"archived"})"},
            };

            // Concatenate all frames and send them in intentionally tiny fragmented chunks
            // that split headers and payloads across writes.
            std::vector<std::uint8_t> stream;
            for (auto const& f : expected) {
                std::vector<std::uint8_t> encoded;
                CHECK(encode_frame(f, encoded));
                stream.insert(stream.end(), encoded.begin(), encoded.end());
            }

            std::thread writer([client, &stream]() {
                constexpr std::size_t kFrags[] = {3, 5, 4, 1, 7, 2, 13, 19, 11};
                std::size_t pos = 0;
                std::size_t idx = 0;
                while (pos < stream.size()) {
                    const std::size_t step = (std::min)(kFrags[idx % std::size(kFrags)], stream.size() - pos);
                    (void)write_all_pipe_bytes(client, std::span<std::uint8_t const>(stream.data() + pos, step));
                    pos += step;
                    ++idx;
                    ::Sleep(2);
                }
                ::FlushFileBuffers(client);
                ::CloseHandle(client);
            });

            std::vector<EventFrame> received;
            ReadStatus final_status = ReadStatus::WouldBlock;
            const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
            while (std::chrono::steady_clock::now() < deadline) {
                final_status = server.drain_frames(received);
                if (final_status == ReadStatus::EndOfStream ||
                    final_status == ReadStatus::ProtocolError ||
                    final_status == ReadStatus::IoError) {
                    break;
                }
                ::Sleep(5);
            }
            writer.join();

            CHECK(final_status == ReadStatus::EndOfStream);
            CHECK(received.size() == expected.size());
            if (received.size() == expected.size()) {
                for (std::size_t i = 0; i < expected.size(); ++i) {
                    CHECK(received[i].version == expected[i].version);
                    CHECK(received[i].kind == expected[i].kind);
                    CHECK(received[i].flags == expected[i].flags);
                    CHECK(received[i].payload_utf8 == expected[i].payload_utf8);
                }
            }
        }
        server.close();
        CHECK(!server.is_open());
    }

    // 2. Reject bad magic immediately over live pipe
    {
        BinaryEventPipeServer server;
        CHECK(server.open());
        HANDLE client = ::CreateFileW(
            server.pipe_name().c_str(), GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr);
        CHECK(client != INVALID_HANDLE_VALUE);
        if (client != INVALID_HANDLE_VALUE) {
            const std::array<std::uint8_t, 12> bad_magic = {
                'B', 'A', 'D', '!', 1, 1, 0, 0, 2, 0, 0, 0};
            CHECK(write_all_pipe_bytes(client, bad_magic));
            ::CloseHandle(client);

            ReadStatus status = ReadStatus::WaitingForClient;
            EventFrame frame{};
            for (int i = 0; i < 100; ++i) {
                status = server.try_read_frame(frame);
                if (status != ReadStatus::WaitingForClient && status != ReadStatus::WouldBlock) {
                    break;
                }
                ::Sleep(5);
            }
            CHECK(status == ReadStatus::ProtocolError);
            CHECK(server.protocol_error() == ProtocolErrorCode::BadMagic);
        }
    }

    // 3. Reject oversized payload (> 4 MiB) immediately on header without waiting for body
    {
        BinaryEventPipeServer server;
        CHECK(server.open());
        HANDLE client = ::CreateFileW(
            server.pipe_name().c_str(), GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr);
        CHECK(client != INVALID_HANDLE_VALUE);
        if (client != INVALID_HANDLE_VALUE) {
            const auto oversized_hdr = encode_header(EventKind::Activity, 0, kMaxPayloadBytes + 1);
            CHECK(write_all_pipe_bytes(client, oversized_hdr));

            ReadStatus status = ReadStatus::WaitingForClient;
            EventFrame frame{};
            for (int i = 0; i < 100; ++i) {
                status = server.try_read_frame(frame);
                if (status != ReadStatus::WaitingForClient && status != ReadStatus::WouldBlock) {
                    break;
                }
                ::Sleep(5);
            }
            ::CloseHandle(client);
            CHECK(status == ReadStatus::ProtocolError);
            CHECK(server.protocol_error() == ProtocolErrorCode::PayloadTooLarge);
        }
    }

    // 4. Reject invalid version and invalid kind in FrameDecoder
    {
        FrameDecoder dec_ver;
        auto bad_ver = encode_header(EventKind::SyncLifecycle, 0, 0, 2);
        dec_ver.push_bytes(bad_ver);
        EventFrame f{};
        CHECK(dec_ver.try_pop(f) == ReadStatus::ProtocolError);
        CHECK(dec_ver.error() == ProtocolErrorCode::UnsupportedVersion);

        FrameDecoder dec_kind;
        auto bad_kind = encode_header(static_cast<EventKind>(99), 0, 0, 1);
        dec_kind.push_bytes(bad_kind);
        CHECK(dec_kind.try_pop(f) == ReadStatus::ProtocolError);
        CHECK(dec_kind.error() == ProtocolErrorCode::InvalidKind);
    }

    // 5. Reject truncated frame on EOF over live pipe
    {
        BinaryEventPipeServer server;
        CHECK(server.open());
        HANDLE client = ::CreateFileW(
            server.pipe_name().c_str(), GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr);
        CHECK(client != INVALID_HANDLE_VALUE);
        if (client != INVALID_HANDLE_VALUE) {
            const auto hdr = encode_header(EventKind::SyncSummary, 0, 20);
            CHECK(write_all_pipe_bytes(client, hdr));
            const std::array<std::uint8_t, 5> partial = {'{', '"', 'a', '"', ':'};
            CHECK(write_all_pipe_bytes(client, partial));
            ::CloseHandle(client);

            ReadStatus status = ReadStatus::WaitingForClient;
            EventFrame frame{};
            for (int i = 0; i < 100; ++i) {
                status = server.try_read_frame(frame);
                if (status != ReadStatus::WaitingForClient && status != ReadStatus::WouldBlock) {
                    break;
                }
                ::Sleep(5);
            }
            CHECK(status == ReadStatus::ProtocolError);
            CHECK(server.protocol_error() == ProtocolErrorCode::TruncatedFrame);
        }
    }
}

} // namespace

int wmain(int argc, wchar_t** argv) {
    if (argc >= 2 && std::wstring_view(argv[1]) == L"--helper") {
        if (argc == 3 && std::wstring_view(argv[2]) == L"pipe-lifetime") {
            test_child_pipe_lifetime();
            test_binary_event_pipe_reopen();
            test_binary_event_pipe();
            std::cout << "pipe-lifetime: " << g_checks << " checks, " << g_failures << " failures\n";
            return g_failures == 0 ? 0 : 1;
        }
        return run_helper_mode(argc, argv);
    }

    test_process_runner_quoting();
    test_process_runner_unique_handle_and_env_wipe();
    test_process_runner_execution();
    test_provider_registry();
    test_ui_guards();
    // A broken nonblocking poll or cancellation destructor cannot be timed
    // out from its own stack. Isolate those calls behind a process deadline.
    auto env = process_runner::SanitizedEnvBlock::from_current_process_allowlist();
    process_runner::RunOptions opts{};
    opts.timeout = std::chrono::seconds(20);
    auto pipes = process_runner::run_process(current_exe_path(), L"--helper pipe-lifetime", env, opts);
    std::cout << pipes.stdout_bytes;
    std::cerr << pipes.stderr_bytes;
    CHECK(!pipes.timed_out);
    CHECK(pipes.ok());
    CHECK(pipes.stdout_bytes.starts_with("pipe-lifetime: "));

    std::cout << "shared_infra_test: " << g_checks << " checks, " << g_failures << " failures\n";
    return g_failures == 0 ? 0 : 1;
}
