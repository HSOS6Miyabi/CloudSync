// The desktop side of tests/golden/ipc; src/desktop_ipc/golden_tests.rs is the
// agent side. The frames are written down once from the documented layout, never
// regenerated from the code they check.
//
// desktop_ipc.h starts its server itself, so this program is that server too: it
// compares the request with one golden file and answers with another.
#include "binary_event_pipe.h"
#include "desktop_ipc.h"

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <string>
#include <vector>

namespace {
using Bytes = std::vector<std::uint8_t>;
std::filesystem::path g_golden;
int g_checks = 0, g_failures = 0;

void check(bool ok, char const* text, std::string const& name, int line) {
    ++g_checks;
    if (!ok) {
        ++g_failures;
        std::cerr << "FAIL [line " << line << "] " << name << ": " << text << "\n";
    }
}
#define CHECK(name, expr) check(static_cast<bool>(expr), #expr, name, __LINE__)

Bytes golden(std::string const& name) {
    std::ifstream file(g_golden / (name + ".bin"), std::ios::binary);
    if (!file) {
        std::cerr << "missing golden file " << name << "\n";
        std::exit(2);
    }
    return Bytes(std::istreambuf_iterator<char>(file), {});
}

// --- server role -----------------------------------------------------------
bool read_all(HANDLE pipe, std::uint8_t* data, std::size_t size) {
    while (size) {
        DWORD got = 0;
        if (!ReadFile(pipe, data, static_cast<DWORD>(size), &got, nullptr) || !got) return false;
        data += got;
        size -= got;
    }
    return true;
}
std::string variable(wchar_t const* name) {
    wchar_t value[256]{};
    DWORD n = GetEnvironmentVariableW(name, value, 256);
    return std::filesystem::path(std::wstring(value, n < 256 ? n : 0)).string();
}
int serve(wchar_t const* name) {
    HANDLE pipe = CreateNamedPipeW(name, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_REJECT_REMOTE_CLIENTS, 1, 65536, 65536, 0, nullptr);
    if (pipe == INVALID_HANDLE_VALUE) return 2;
    const Bytes expected = golden(variable(L"CS_GOLDEN_REQUEST")), quit = golden("request-quit");
    const Bytes response = golden(variable(L"CS_GOLDEN_RESPONSE"));
    for (;;) {
        if (!ConnectNamedPipe(pipe, nullptr) && GetLastError() != ERROR_PIPE_CONNECTED) return 2;
        Bytes request(desktop_ipc::HEADER_LEN);
        while (read_all(pipe, request.data(), desktop_ipc::HEADER_LEN)) {
            std::uint32_t length = 0;
            std::memcpy(&length, request.data() + 8, 4);
            if (length > desktop_ipc::MAX_REQUEST_PAYLOAD) return 3;
            request.resize(desktop_ipc::HEADER_LEN + length);
            if (length && !read_all(pipe, request.data() + desktop_ipc::HEADER_LEN, length)) return 3;
            if (request == quit) return 0;
            if (request != expected) {
                std::cerr << "request differs from " << variable(L"CS_GOLDEN_REQUEST") << "\n";
                return 3;
            }
            DWORD written = 0;
            WriteFile(pipe, response.data(), static_cast<DWORD>(response.size()), &written, nullptr);
            FlushFileBuffers(pipe);
            std::uint32_t announced = 0;
            std::memcpy(&announced, response.data() + 8, 4);
            if (desktop_ipc::HEADER_LEN + announced > response.size()) return 0; // ends in the middle of the frame
            request.resize(desktop_ipc::HEADER_LEN);
        }
        DisconnectNamedPipe(pipe);
    }
}

// --- desktop role ----------------------------------------------------------
struct Server {
    HANDLE job = CreateJobObjectW(nullptr, nullptr);
    Server(wchar_t const* request, wchar_t const* response) {
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        SetInformationJobObject(job, JobObjectExtendedLimitInformation, &limits, sizeof(limits));
        desktop_ipc::set_job(job);
        SetEnvironmentVariableW(L"CS_GOLDEN_REQUEST", request);
        SetEnvironmentVariableW(L"CS_GOLDEN_RESPONSE", response);
    }
    ~Server() {
        desktop_ipc::shutdown();
        CloseHandle(job);
    }
};

const std::wstring kPath = L"D:\\\u540c\u6b65\\\u62a5\u544a.txt";

void successful_calls() {
    {
        Server server(L"request-mount-status", L"response-mount-status");
        MountSnapshot out;
        CHECK("mount_status", desktop_ipc::mount_status(out));
        CHECK("mount_status", out.available && out.updatedAt == 1700000000456 && out.mounts.size() == 1 && out.stale.size() == 1);
        if (out.mounts.size() == 1 && out.stale.size() == 1) {
            auto const& m = out.mounts[0];
            CHECK("mount", m.mountpoint == L"Z:" && m.remote == L"remote:\u6876" && m.backend == L"s3" && m.state == L"mounted");
            CHECK("mount", m.pid == 1234 && m.networkMode && m.hasDriveType && m.driveType == 3 && m.volname == L"\u4e91\u76d8" && !m.readOnly);
            CHECK("mount", m.profile == L"default" && m.cacheMode == L"full" && m.cacheDir == L"C:\\cache" && m.cacheMaxSize == L"10G" && m.cacheMaxAge == L"1h");
            CHECK("mount", m.readAhead == L"128M" && m.readChunkSize == L"8M" && m.dirCacheTime == L"5m" && m.attrTimeout == L"1s" && m.startedAt == 1700000000123);
            CHECK("mount", m.hasError && m.error == L"boom" && m.hasControlPort && m.controlPort == 65535 && m.hasControlToken && m.controlToken == L"token");
            CHECK("mount", m.hasDaemonPid && m.daemonPid == 4242 && m.hasRoot && m.root == L"D:\\\u540c\u6b65" && m.hasDriver && m.driver == L"winfsp");
            auto const& s = out.stale[0];
            CHECK("stale mount", s.mountpoint == L"Y:" && s.startedAt == 1700000000123);
            CHECK("stale mount", !s.hasDriveType && !s.hasError && !s.hasControlPort && !s.hasControlToken && !s.hasDaemonPid && !s.hasRoot && !s.hasDriver);
        }
    }
    {
        Server server(L"request-shell-lookup", L"response-shell-lookup");
        ShellSelection out;
        CHECK("shell_lookup", desktop_ipc::shell_lookup(kPath, out));
        CHECK("shell_lookup", out.valid && out.profile == L"default" && out.root == L"D:\\\u540c\u6b65" && out.state == L"C:\\state" && out.mode == L"client");
        CHECK("shell_lookup", out.cloud && out.rootId == L"root-id" && out.stateId == L"state-id" && out.processorFamily == L"cloudsync");
        CHECK("shell_lookup", out.relative == L"\u62a5\u544a.txt" && !out.excluded && out.repositoryPath == L"\u62a5\u544a.txt");
        auto frame = golden("response-shell-lookup");
        Bytes payload(frame.begin()+desktop_ipc::HEADER_LEN,frame.end());
        auto missing=payload;missing.resize(missing.size()-13); // length + "cloudsync"
        ShellSelection refused;
        CHECK("shell_lookup missing family", !desktop_ipc::detail::decode_shell_selection(missing,refused)&&!refused.valid);
        auto unknown=payload;
        std::string invalid="undefined";
        std::copy(invalid.begin(),invalid.end(),unknown.end()-invalid.size());
        CHECK("shell_lookup unknown family", !desktop_ipc::detail::decode_shell_selection(unknown,refused)&&!refused.valid);
        auto mismatch=missing;mismatch.insert(mismatch.end(),{6,0,0,0,'r','e','s','t','i','c'});
        CHECK("shell_lookup mismatched family", !desktop_ipc::detail::decode_shell_selection(mismatch,refused)&&!refused.valid);
        payload.push_back(0);
        CHECK("shell_lookup trailing bytes", !desktop_ipc::detail::decode_shell_selection(payload,refused)&&!refused.valid);
    }
    {
        Server server(L"request-shell-lookup", L"response-shell-lookup-restic");
        ShellSelection out;
        CHECK("shell_lookup restic", desktop_ipc::shell_lookup(kPath,out));
        CHECK("shell_lookup restic", out.valid&&out.processorFamily==L"restic"&&out.mode==L"restic"&&!out.cloud);
    }
    {
        Server server(L"request-storage-usage", L"response-storage-usage");
        CapacityInfo out;
        CHECK("storage_usage", desktop_ipc::storage_usage_root(kPath, out));
        CHECK("storage_usage", out.valid && out.state == L"ok" && out.backend == L"s3" && out.source == L"provider" && out.detail == L"\u7ec6\u8282" && out.error.empty());
        CHECK("storage_usage", out.hasTotal && out.total == (1ull << 40) && !out.hasUsed && out.hasFree && out.free == 5 && out.hasPercent && out.percent == 12.5);
        CHECK("storage_usage", out.hasWorkspace && out.workspace == 0 && out.collectedAt == 1700000000);
    }
    {
        Server server(L"request-storage-usage-v2", L"response-storage-usage-v2");
        std::string json;
        std::wstring error;
        CHECK("storage_usage_v2", desktop_ipc::storage_usage_v2_json(desktop_ipc::StorageUsageKind::ResticRepo, L"D:\\\u540c\u6b65",
            L"C:\\s.json", L"", L"https://example.test", L"D:\\repo", L"geheim", json, error));
        CHECK("storage_usage_v2", json == "{\"state\":\"ok\"}");
    }
}

void refused_responses() {
    struct Case { wchar_t const* response; wchar_t const* error; };
    for (auto const& c : {
             Case{L"response-error", L"\u4e91\u7aef\u4e0d\u53ef\u7528"},
             Case{L"response-bad-request", L"bad path"},
             Case{L"response-unknown-op", L"unknown"},
             Case{L"response-wrong-version", L"IPC response header is invalid"},
             Case{L"response-wrong-magic", L"IPC response header is invalid"},
             Case{L"response-other-op", L"IPC response operation mismatch"},
             Case{L"response-over-max-header", L"IPC response is too large"},
             Case{L"response-truncated", L"IPC response payload was truncated"},
             Case{L"response-trailing-bytes", L""},
         }) {
        Server server(L"request-mount-status", c.response);
        MountSnapshot out;
        const auto name = std::filesystem::path(c.response).string();
        CHECK(name, !desktop_ipc::mount_status(out));
        CHECK(name, !out.available && out.mounts.empty() && out.error == c.error);
    }
    // Over the request limit nothing may be sent; BadRequest is the local answer.
    Bytes response;
    std::wstring error;
    CHECK("request limit", desktop_ipc::detail::rpc_on_handle(INVALID_HANDLE_VALUE, nullptr, desktop_ipc::OP_CLI_JSON_RPC,
        Bytes(desktop_ipc::MAX_REQUEST_PAYLOAD + 1), response, error, 1) == desktop_ipc::detail::Rpc::BadRequest);
}

void events() {
    using namespace binary_event_pipe;
    struct Valid { char const* name; EventKind kind; std::string payload; };
    for (auto const& c : {
             Valid{"event-lifecycle", EventKind::SyncLifecycle, "{\"event\":\"sync_start\"}"},
             Valid{"event-transfer", EventKind::Transfer, "{\"path\":\"\xE6\x96\x87\xE6\xA1\xA3/a.txt\",\"completed_bytes\":4096}"},
             Valid{"event-empty", EventKind::ProviderNotice, ""},
         }) {
        const Bytes frame = golden(c.name);
        Bytes encoded;
        CHECK(c.name, encode_frame(EventFrame{1, c.kind, 0, c.payload}, encoded) && encoded == frame);
        FrameDecoder decoder;
        EventFrame out;
        // One byte at a time: no split of a frame may change the result.
        for (std::size_t i = 0; i + 1 < frame.size(); ++i) {
            decoder.push_bytes({&frame[i], 1});
            CHECK(c.name, decoder.try_pop(out) == ReadStatus::WouldBlock);
        }
        decoder.push_bytes({&frame.back(), 1});
        CHECK(c.name, decoder.try_pop(out) == ReadStatus::FrameReady);
        CHECK(c.name, out.kind == c.kind && out.flags == 0 && out.payload_utf8 == c.payload && decoder.buffered_bytes() == 0);
    }
    struct Refused { char const* name; ProtocolErrorCode error; };
    for (auto const& c : {
             Refused{"event-unknown-kind", ProtocolErrorCode::InvalidKind},
             Refused{"event-kind-zero", ProtocolErrorCode::InvalidKind},
             Refused{"event-wrong-version", ProtocolErrorCode::UnsupportedVersion},
             Refused{"event-wrong-magic", ProtocolErrorCode::BadMagic},
             Refused{"event-over-max-header", ProtocolErrorCode::PayloadTooLarge},
         }) {
        FrameDecoder decoder;
        EventFrame out;
        decoder.push_bytes(golden(c.name));
        CHECK(c.name, decoder.try_pop(out) == ReadStatus::ProtocolError && decoder.error() == c.error);
    }
    {
        FrameDecoder decoder;
        EventFrame out;
        decoder.push_bytes(golden("event-max-length-header"));
        CHECK("event-max-length-header", decoder.try_pop(out) == ReadStatus::WouldBlock);
    }
    // Only the end of the pipe tells a cut-off frame from a slow one.
    for (auto name : {"event-truncated", "event-truncated-header"}) {
        BinaryEventPipeServer server;
        CHECK(name, server.open());
        HANDLE client = CreateFileW(server.pipe_name().c_str(), GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr);
        CHECK(name, client != INVALID_HANDLE_VALUE);
        if (client == INVALID_HANDLE_VALUE) continue;
        const Bytes frame = golden(name);
        DWORD written = 0;
        CHECK(name, WriteFile(client, frame.data(), static_cast<DWORD>(frame.size()), &written, nullptr) && written == frame.size());
        CloseHandle(client);
        EventFrame out;
        ReadStatus status = ReadStatus::WaitingForClient;
        for (int i = 0; i < 400 && (status == ReadStatus::WaitingForClient || status == ReadStatus::WouldBlock); ++i) {
            if (i) Sleep(5);
            status = server.try_read_frame(out);
        }
        CHECK(name, status == ReadStatus::ProtocolError && server.protocol_error() == ProtocolErrorCode::TruncatedFrame);
    }
}
} // namespace

int wmain(int argc, wchar_t** argv) {
    wchar_t directory[32768]{};
    if (argc == 4 && std::wstring(argv[1]) == L"ipc-server") {
        g_golden = std::wstring(directory, GetEnvironmentVariableW(L"CS_GOLDEN_DIR", directory, 32768));
        return serve(argv[3]);
    }
    if (argc != 2) {
        std::cerr << "usage: ipc_golden_test <tests/golden/ipc>\n";
        return 2;
    }
    g_golden = argv[1];
    SetEnvironmentVariableW(L"CS_GOLDEN_DIR", argv[1]);
    wchar_t self[32768]{};
    GetModuleFileNameW(nullptr, self, 32768);
    SetEnvironmentVariableW(L"CLOUDSYNC_IPC_SERVER", self);
    events();
    successful_calls();
    refused_responses();
    std::cout << "ipc_golden_test: " << g_checks << " checks, " << g_failures << " failures\n";
    return g_failures ? 1 : 0;
}
