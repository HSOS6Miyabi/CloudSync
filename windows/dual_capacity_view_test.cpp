// Standalone x64 C++20 contract unit tests for dual_capacity_route.h plus
// real WinRT/WinUI 3 header compilation verification fixture for
// dual_capacity_view.h (enabled with -DCLOUDSYNC_VERIFY_WINUI_HEADERS=1).
//
// Compile & run pure C++20 contract tests (zero WinUI deps):
//   cl /nologo /std:c++20 /EHsc /utf-8 /W4 /WX /UNDEBUG windows\dual_capacity_view_test.cpp /Fe:dual_capacity_route_test.exe
//
// Compile & run with real WinRT/WinUI 3 header verification:
//   cl /nologo /std:c++20 /EHsc /utf-8 /W4 /WX /UNDEBUG /bigobj /DUNICODE /D_UNICODE /DNOMINMAX /DWIN32_LEAN_AND_MEAN /DCLOUDSYNC_VERIFY_WINUI_HEADERS=1 /I"<winapp-include>" windows\dual_capacity_view_test.cpp /Fe:dual_capacity_winui_test.exe /link WindowsApp.lib ole32.lib advapi32.lib bcrypt.lib

#include "dual_capacity_route.h"

#include <cassert>
#include <cmath>
#include <cstdint>
#include <iostream>
#include <string>
#include <string_view>

#if defined(CLOUDSYNC_VERIFY_WINUI_HEADERS) && CLOUDSYNC_VERIFY_WINUI_HEADERS

#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <windows.h>
#ifdef GetCurrentTime
#undef GetCurrentTime
#endif
#include <algorithm>
#include <chrono>
#include <filesystem>
#include <memory>
#include <optional>
#include <stdexcept>
#include <vector>

#include <winrt/Windows.Data.Json.h>
#include <winrt/Windows.Foundation.h>
#include <winrt/Windows.Foundation.Collections.h>
#include <winrt/Windows.UI.h>
#include <winrt/Windows.UI.Text.h>
#include <winrt/Microsoft.UI.h>
#include <winrt/Microsoft.UI.Dispatching.h>
#include <winrt/Microsoft.UI.Text.h>
#include <winrt/Microsoft.UI.Xaml.h>
#include <winrt/Microsoft.UI.Xaml.Controls.h>
#include <winrt/Microsoft.UI.Xaml.Controls.Primitives.h>
#include <winrt/Microsoft.UI.Xaml.Media.h>
#include <winrt/Microsoft.UI.Xaml.Automation.h>
#include <winrt/Microsoft.UI.Xaml.Automation.Peers.h>

#include "desktop_ipc.h"
#include "process_runner.h"
#include "quota_messages.h"
#include "sftp_capability_status.h"

namespace dual_capacity_winui_verify {

namespace fs = std::filesystem;
using namespace winrt;
using namespace winrt::Microsoft::UI::Xaml;
using namespace winrt::Microsoft::UI::Xaml::Controls;
using namespace winrt::Microsoft::UI::Xaml::Media;
namespace Automation = winrt::Microsoft::UI::Xaml::Automation;

namespace ui {
inline bool chinese() { return true; }
inline std::wstring tr(std::wstring const& s) { return s; }
inline hstring htr(wchar_t const* s) { return hstring(s); }
} // namespace ui

struct WpsCandidateSecret {};

struct CapacityRequestFence {
    uint64_t generation = 0;
    uint64_t request = 0;
    static constexpr wchar_t const* unavailable_child_phase(bool confirmed, DWORD waitResult) {
        if (waitResult == WAIT_OBJECT_0) return L"disconnected";
        if (!confirmed || waitResult != WAIT_TIMEOUT) return L"connecting";
        return nullptr;
    }
};

struct CapacityConnection {
    enum class Kind { Pending, WorkspaceVolume, DestinationVolume, Unsupported, WebDavQuota, WpsQuota, SftpVolume };
    Kind kind = Kind::Pending;
    std::wstring root, config, backend;
    bool stable() const { return true; }
};

inline SolidColorBrush brush(uint8_t r, uint8_t g, uint8_t b, uint8_t a = 255) {
    return SolidColorBrush(winrt::Windows::UI::Color{a, r, g, b});
}
inline SolidColorBrush accent_brush(ElementTheme theme) {
    return theme == ElementTheme::Dark ? brush(96, 205, 255) : brush(0, 103, 192);
}
inline SolidColorBrush critical_brush(ElementTheme theme) {
    return theme == ElementTheme::Dark ? brush(255, 163, 163) : brush(176, 32, 32);
}
inline SolidColorBrush warning_brush(ElementTheme theme) {
    return theme == ElementTheme::Dark ? brush(255, 205, 128) : brush(148, 82, 0);
}
inline SolidColorBrush subdued_brush(ElementTheme theme) {
    return theme == ElementTheme::Dark ? brush(160, 168, 178) : brush(96, 106, 118);
}
inline TextBlock raw_text(hstring const& value, double size = 14, bool bold = false) {
    TextBlock t;
    t.Text(value);
    t.FontSize(size);
    t.TextWrapping(TextWrapping::Wrap);
    if (bold) t.FontWeight(winrt::Microsoft::UI::Text::FontWeights::SemiBold());
    return t;
}
inline TextBlock raw_subdued(hstring const& value, double size = 13) {
    auto t = raw_text(value, size);
    t.Opacity(0.72);
    return t;
}
inline FontIcon glyph(hstring const& symbol, double size = 18) {
    FontIcon icon;
    icon.FontFamily(FontFamily(L"Segoe Fluent Icons"));
    icon.Glyph(symbol);
    icon.FontSize(size);
    return icon;
}
inline Button icon_button(hstring const& label, hstring const& symbol) {
    Button b;
    b.Content(glyph(symbol));
    b.Padding({8, 8, 8, 8});
    b.Background(brush(0, 0, 0, 0));
    Automation::AutomationProperties::SetName(b, label);
    ToolTipService::SetToolTip(b, box_value(label));
    return b;
}
inline void col_def(Grid const& grid, GridUnitType unit, double value = 1) {
    ColumnDefinition c;
    c.Width({value, unit});
    grid.ColumnDefinitions().Append(c);
}
inline void ellipsis(TextBlock const& t) {
    t.TextWrapping(TextWrapping::NoWrap);
    t.TextTrimming(TextTrimming::CharacterEllipsis);
    t.MaxLines(1);
}
inline uint64_t unix_time() {
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::now().time_since_epoch()).count());
}
inline fs::path executable_dir() { return fs::current_path(); }
inline std::wstring quote(std::wstring const& s) { return dual_capacity::quote_cli_arg(s); }
inline std::wstring trim_copy(std::wstring value) {
    size_t first = 0, last = value.size();
    while (first < last && iswspace(value[first])) ++first;
    while (last > first && iswspace(value[last - 1])) --last;
    return value.substr(first, last - first);
}
inline std::vector<wchar_t> child_environment(
    std::wstring const&,
    std::wstring const& = {},
    std::wstring const& = {},
    std::wstring const& = {},
    WpsCandidateSecret const* = nullptr) {
    return std::vector<wchar_t>{0, 0};
}
inline CapacityInfo parse_capacity(std::string const&) { return CapacityInfo{}; }
inline std::wstring load_secret(wchar_t const* = L"Token") { return {}; }
inline winrt::Windows::Data::Json::JsonObject read_storage_json(fs::path const&) {
    return winrt::Windows::Data::Json::JsonObject{};
}

// Use the actual card type in the same private namespace as the product.
#include "connection_security_ui.h"

// Faithful mirror of struct App in windows/main.cpp hosting dual_capacity_view.h.
struct HostApp : winrt::implements<HostApp, winrt::Windows::Foundation::IInspectable> {
    bool quitting = false;
    HANDLE child = nullptr;
    DWORD currentChildPid = 0;
    int connectedWorkspaceMode = -1;
    fs::path activeRoot;
    fs::path activeState;
    std::wstring activeEndpoint;
    ::connection_security_ui::Settings activeNativeConnectionSecurity{};
    std::unique_ptr<connection_security_card_ui::Card> nativeSecurity;
    std::wstring activeConfig;
    CapacityRequestFence capacityFence{};
    CapacityConnection capacityConnection{};
    bool capacityConnectionConfirmed = false;
    sftp_status::VolumeSnapshot sftpVolumeSnapshot{};

    TextBox server{nullptr}, root{nullptr}, state{nullptr}, storageConfig{nullptr};
    PasswordBox token{nullptr}, repositoryPassword{nullptr};

    int mode() const { return 0; }
    ElementTheme settings_theme() const { return ElementTheme::Default; }
    ElementTheme panel_theme() const { return ElementTheme::Default; }
    void trace(std::string const&) {}

#include "dual_capacity_view.h"
};

inline void verify_winui_companion_helpers() {
    CapacityInfo info{};
    info.valid = true;
    info.state = L"ok";
    info.backend = L"s3";
    info.source = L"workspace-usage";
    info.hasUsed = true;
    info.used = 1048576ULL * 512ULL;
    info.collectedAt = 1735000000ULL;

    auto report = HostApp::dual_capacity_from_info(info);
    assert(report.valid);
    assert(report.state == L"ok");
    assert(report.backend == L"s3");
    assert(report.source == L"workspace-usage");
    assert(report.has_used && !report.has_total);
    assert(report.used == info.used);
    assert(dual_capacity::validate_slot_report(report));

    std::string noisy = "warn: transient header\n{\"version\":1,\"state\":\"ok\"}\r\n";
    auto extracted = HostApp::dual_capacity_extract_json_line(noisy);
    assert(extracted == "{\"version\":1,\"state\":\"ok\"}");

    // Verify member function pointer signatures compile cleanly against real WinRT/WinUI 3 types.
    auto makePtr = &HostApp::make_dual_capacity_view;
    auto applyPtr = &HostApp::apply_dual_capacity;
    auto resetPtr = &HostApp::reset_dual_capacity_connection;
    auto refreshPtr = &HostApp::refresh_dual_capacity;
    auto pollPtr = &HostApp::poll_dual_capacity;
    assert(makePtr != nullptr);
    assert(applyPtr != nullptr);
    assert(resetPtr != nullptr);
    assert(refreshPtr != nullptr);
    assert(pollPtr != nullptr);

    // Verify bilingual slot headings for Google Drive (mode 5) and OneDrive (mode 6)
    // alongside Local Disk Space in both sidebar and tray flyout helpers.
    {
        dual_capacity::DualCapacityScope gdScope{};
        gdScope.mode = dual_capacity::google_drive_mode;
        gdScope.connected = true;
        gdScope.remote_backend = L"google-drive";

        dual_capacity::SlotReport okRemote{};
        okRemote.valid = true;
        okRemote.state = L"ok";
        okRemote.backend = L"google-drive";
        okRemote.source = L"provider-quota";
        okRemote.has_total = true;
        okRemote.total = 15ULL * 1024ULL * 1024ULL * 1024ULL;
        okRemote.has_used = true;
        okRemote.used = 3ULL * 1024ULL * 1024ULL * 1024ULL;
        okRemote.has_free = true;
        okRemote.free = 12ULL * 1024ULL * 1024ULL * 1024ULL;
        okRemote.collected_at = 1735000010ULL;

        dual_capacity::SlotReport okLocal{};
        okLocal.valid = true;
        okLocal.state = L"ok";
        okLocal.backend = L"local";
        okLocal.source = L"local-volume";
        okLocal.has_total = true;
        okLocal.total = 500ULL * 1024ULL * 1024ULL * 1024ULL;
        okLocal.has_used = true;
        okLocal.used = 200ULL * 1024ULL * 1024ULL * 1024ULL;
        okLocal.has_free = true;
        okLocal.free = 300ULL * 1024ULL * 1024ULL * 1024ULL;
        okLocal.collected_at = 1735000010ULL;

        auto gdRemoteZh = dual_capacity::format_remote_slot(gdScope, okRemote, false, true);
        auto gdRemoteEn = dual_capacity::format_remote_slot(gdScope, okRemote, false, false);
        auto localZh = dual_capacity::format_local_slot(true, okLocal, false, true);
        auto localEn = dual_capacity::format_local_slot(true, okLocal, false, false);

        assert(HostApp::dual_capacity_slot_heading(gdScope, gdRemoteZh, true, true) == L"Google Drive");
        assert(HostApp::dual_capacity_slot_heading(gdScope, gdRemoteEn, true, false) == L"Google Drive");
        assert(HostApp::dual_capacity_slot_heading(gdScope, localZh, false, true) == L"本地磁盘");
        assert(HostApp::dual_capacity_slot_heading(gdScope, localEn, false, false) == L"Local disk");

        dual_capacity::DualCapacityScope odScope = gdScope;
        odScope.mode = dual_capacity::onedrive_mode;
        odScope.remote_backend = L"onedrive";
        okRemote.backend = L"onedrive";
        auto odRemoteZh = dual_capacity::format_remote_slot(odScope, okRemote, false, true);
        auto odRemoteEn = dual_capacity::format_remote_slot(odScope, okRemote, false, false);
        assert(HostApp::dual_capacity_slot_heading(odScope, odRemoteZh, true, true) == L"OneDrive");
        assert(HostApp::dual_capacity_slot_heading(odScope, odRemoteEn, true, false) == L"OneDrive");
        assert(HostApp::dual_capacity_slot_heading(odScope, localZh, false, true) == L"本地磁盘");
        assert(HostApp::dual_capacity_slot_heading(odScope, localEn, false, false) == L"Local disk");
    }
}

} // namespace dual_capacity_winui_verify

#endif // CLOUDSYNC_VERIFY_WINUI_HEADERS

namespace {

using namespace dual_capacity;

void test_all_modes_remote_and_local_routing() {
    // Mode 0: CloudSync Server -> --server <url> --json + CLOUDSYNC_TOKEN env var (never CLI!)
    {
        DualCapacityScope scope{};
        scope.mode = 0;
        scope.connected = true;
        scope.server_url = L"https://sync.example.com:8443";
        scope.workspace_root = L"D:\\Users\\alice\\CloudSync Folder";

        auto plan = build_dual_query_plan(scope);
        assert(plan.remote.executable);
        assert(plan.remote.kind == RemoteQueryKind::ServerApi);
        assert(plan.remote.pass_cloudsync_token_env);
        assert(!plan.remote.pass_restic_password_env);
        assert(plan.remote.arguments == L"storage-usage --server \"https://sync.example.com:8443\" --json");
        auto explicit_scope=scope;
        assert(native_security_mask(explicit_scope.server_security)==2);
        explicit_scope.server_security.flags={true,false,true,true};
        auto explicit_plan=build_remote_query_plan(explicit_scope);
        assert(native_security_mask(explicit_scope.server_security)==13);
        assert(explicit_plan.arguments.find(L"--ignore-tls-certificate-errors=true")!=std::wstring::npos);
        assert(explicit_plan.arguments.find(L"--follow-redirects=false")!=std::wstring::npos);
        assert(explicit_plan.arguments.find(L"--allow-cross-domain-redirects=true")!=std::wstring::npos);
        assert(explicit_plan.arguments.find(L"--allow-credential-forwarding=true")!=std::wstring::npos);
        assert(plan.remote.arguments.find(L"token") == std::wstring::npos);
        assert(plan.remote.arguments.find(L"CLOUDSYNC_TOKEN") == std::wstring::npos);

        assert(plan.local.executable);
        assert(plan.local.allow_ipc);
        assert(plan.local.arguments == L"storage-usage --root \"D:\\Users\\alice\\CloudSync Folder\" --json");
    }

    // Mode 0 rejects invalid/injected server URLs
    {
        DualCapacityScope bad{};
        bad.mode = 0;
        bad.connected = true;
        bad.server_url = L"https://sync.example.com --token leaked";
        bad.workspace_root = L"D:\\Work";

        auto plan = build_dual_query_plan(bad);
        assert(!plan.remote.executable);
        assert(plan.remote.kind == RemoteQueryKind::None);
        assert(plan.local.executable);
    }

    // Mode 1: Direct (WebDAV / SFTP / S3 / Local / FTP) -> --storage <config> --json
    for (wchar_t const* backend : {L"webdav", L"sftp", L"s3", L"local", L"ftp", L"ftps"}) {
        DualCapacityScope scope{};
        scope.mode = 1;
        scope.connected = true;
        scope.storage_config = L"C:\\Config\\direct-storage.json";
        scope.workspace_root = L"D:\\DirectRoot";
        scope.remote_backend = backend;

        auto plan = build_dual_query_plan(scope);
        assert(plan.remote.executable);
        assert(plan.remote.kind == RemoteQueryKind::StorageConfig);
        assert(!plan.remote.pass_cloudsync_token_env);
        assert(!plan.remote.pass_restic_password_env);
        assert(plan.remote.arguments == L"storage-usage --storage \"C:\\Config\\direct-storage.json\" --json");
        assert(plan.remote.expected_backend == backend);
        assert(plan.local.executable);
        assert(plan.local.arguments == L"storage-usage --root \"D:\\DirectRoot\" --json");
    }

    // Mode 2: Restic with --restic-repo fallback
    {
        DualCapacityScope scope{};
        scope.mode = 2;
        scope.connected = true;
        scope.restic_repo = L"s3:https://s3.example.com/restic-bucket";
        scope.workspace_root = L"D:\\ResticWork";

        auto plan = build_dual_query_plan(scope);
        assert(plan.remote.executable);
        assert(plan.remote.kind == RemoteQueryKind::ResticRepo);
        assert(!plan.remote.pass_cloudsync_token_env);
        assert(plan.remote.pass_restic_password_env);
        assert(plan.remote.arguments == L"storage-usage --restic-repo \"s3:https://s3.example.com/restic-bucket\" --json");
        assert(plan.local.executable);
        assert(plan.local.arguments == L"storage-usage --root \"D:\\ResticWork\" --json");
    }

    // Mode 2: Restic with storage config prefers --storage <config>
    {
        DualCapacityScope scope{};
        scope.mode = 2;
        scope.connected = true;
        scope.storage_config = L"C:\\Config\\restic-storage.json";
        scope.restic_repo = L"s3:https://ignored.example.com/repo";
        scope.workspace_root = L"D:\\ResticWork";

        auto plan = build_dual_query_plan(scope);
        assert(plan.remote.executable);
        assert(plan.remote.kind == RemoteQueryKind::StorageConfig);
        assert(plan.remote.pass_restic_password_env);
        assert(plan.remote.arguments == L"storage-usage --storage \"C:\\Config\\restic-storage.json\" --json");
        assert(plan.local.executable);
    }

    // Mode 3: WPS 365 -> --storage <config> [--state <state>] --json
    {
        DualCapacityScope scope{};
        scope.mode = 3;
        scope.connected = true;
        scope.storage_config = L"C:\\Config\\wps.json";
        scope.workspace_root = L"D:\\WpsWork";

        auto plan = build_dual_query_plan(scope);
        assert(plan.remote.executable);
        assert(plan.remote.kind == RemoteQueryKind::StorageConfig);
        assert(!plan.remote.pass_cloudsync_token_env);
        assert(!plan.remote.pass_restic_password_env);
        assert(plan.remote.arguments == L"storage-usage --storage \"C:\\Config\\wps.json\" --json");
        assert(plan.remote.expected_backend == L"wps");
        assert(plan.local.executable);
        assert(plan.local.arguments == L"storage-usage --root \"D:\\WpsWork\" --json");

        // With state_dir set, WPS passes --state <quoted_state>
        scope.state_dir = L"D:\\WpsState\\index";
        auto planWithState = build_dual_query_plan(scope);
        assert(planWithState.remote.executable);
        assert(planWithState.remote.arguments ==
               L"storage-usage --storage \"C:\\Config\\wps.json\" --state \"D:\\WpsState\\index\" --json");

        // Disconnected on-demand probe (require_connected_for_remote = false) works when config exists
        scope.connected = false;
        auto probePlan = build_dual_query_plan(scope, false);
        assert(probePlan.remote.executable);
        assert(probePlan.remote.arguments ==
               L"storage-usage --storage \"C:\\Config\\wps.json\" --state \"D:\\WpsState\\index\" --json");
    }
}

void test_local_independence_when_remote_disconnected_or_failed() {
    DualCapacityScope scope{};
    scope.mode = 3;
    scope.connected = false;
    scope.connecting = false;
    scope.storage_config = L"C:\\Config\\wps.json";
    scope.workspace_root = L"D:\\MyWorkspace";

    auto plan = build_dual_query_plan(scope);
    assert(!plan.remote.executable);
    assert(plan.local.executable);

    SlotReport remoteDisconnected{};
    remoteDisconnected.state = L"disconnected";
    auto remoteView = format_remote_slot(scope, remoteDisconnected, false, true);
    assert(remoteView.kind == SlotPresentationKind::Disconnected);
    assert(remoteView.title == L"WPS 365");
    assert(remoteView.summary == L"点击右上角刷新可查询云端空间");
    assert(remoteView.detail.empty());
    assert(!remoteView.show_bar);
    assert(remoteView.is_muted);

    // Without saved config, disconnected copy says "连接后自动刷新"
    DualCapacityScope noConfigScope = scope;
    noConfigScope.storage_config.clear();
    auto remoteNoConfig = format_remote_slot(noConfigScope, remoteDisconnected, false, true);
    assert(remoteNoConfig.kind == SlotPresentationKind::Disconnected);
    assert(remoteNoConfig.summary == L"连接后自动刷新");
    assert(remoteNoConfig.detail.empty());

    // Local disk still accurately shows total/used/free + workspace bytes!
    SlotReport localOk{};
    localOk.valid = true;
    localOk.state = L"ok";
    localOk.backend = L"local";
    localOk.source = L"local-volume";
    localOk.has_total = true;
    localOk.total = 500ULL * 1024ULL * 1024ULL * 1024ULL;
    localOk.has_used = true;
    localOk.used = 250ULL * 1024ULL * 1024ULL * 1024ULL;
    localOk.has_free = true;
    localOk.free = 250ULL * 1024ULL * 1024ULL * 1024ULL;
    localOk.has_percent = true;
    localOk.percent = 50.0;
    localOk.has_workspace = true;
    localOk.workspace = 2ULL * 1024ULL * 1024ULL * 1024ULL;
    localOk.collected_at = 1735000000ULL;
    assert(validate_slot_report(localOk));

    auto localView = format_local_slot(true, localOk, false, true);
    assert(localView.kind == SlotPresentationKind::QuotaBar);
    assert(localView.title == L"本地磁盘");
    assert(localView.show_bar);
    assert(std::abs(localView.bar_percent - 50.0) < 0.01);
    assert(localView.percent_label == L"50.0%");
    assert(localView.summary == L"250.0 GB / 500.0 GB");
    assert(localView.inline_meta == L"当前工作区 2.0 GB");
    assert(localView.detail.find(L"可用 250.0 GB") != std::wstring::npos);
    assert(localView.source_line == L"来源：本机磁盘卷");
    assert(format_source_label(L"local", L"local-volume", false) == L"Source: Local disk volume");
    assert(format_source_label(L"wps", L"none", true).empty());

    // Remote error does not affect local slot, and does not show robotic defensive copy
    scope.connected = true;
    SlotReport remoteErr{};
    remoteErr.state = L"error";
    remoteErr.backend = L"wps";
    remoteErr.detail = L"quota-timeout";
    auto errView = format_remote_slot(scope, remoteErr, false, true);
    assert(errView.kind == SlotPresentationKind::Error);
    assert(errView.is_error);
    assert(!errView.show_bar);
    assert(errView.summary == L"无法加载云端空间");
    assert(errView.detail.find(L"超时") != std::wstring::npos);
    assert(errView.status_line.empty());
    assert(localView.show_bar);
}

void test_s3_used_only_hides_fake_progress_bar() {
    DualCapacityScope scope{};
    scope.mode = 1;
    scope.connected = true;
    scope.remote_backend = L"s3";
    scope.storage_config = L"C:\\Config\\s3.json";
    scope.workspace_root = L"D:\\S3Sync";

    SlotReport s3Report{};
    s3Report.valid = true;
    s3Report.state = L"ok";
    s3Report.backend = L"s3";
    s3Report.source = L"workspace-usage";
    s3Report.has_total = false;
    s3Report.has_used = true;
    s3Report.used = static_cast<std::uint64_t>(2.5 * 1024.0 * 1024.0 * 1024.0);
    s3Report.has_free = false;
    s3Report.has_percent = false;
    s3Report.collected_at = 1735000001ULL;
    assert(validate_slot_report(s3Report));

    auto zhView = format_remote_slot(scope, s3Report, false, true);
    assert(zhView.kind == SlotPresentationKind::UsedOnly);
    assert(zhView.title == L"S3");
    assert(!zhView.show_bar);
    assert(!zhView.is_over_quota);
    assert(!zhView.is_error);
    assert(zhView.summary == L"已用 2.5 GB（无总配额）");

    auto enView = format_remote_slot(scope, s3Report, false, false);
    assert(enView.kind == SlotPresentationKind::UsedOnly);
    assert(enView.title == L"S3");
    assert(!enView.show_bar);
    assert(enView.summary == L"Used 2.5 GB (no total quota)");

    // Raw English S3 detail string localized in zh mode
    s3Report.detail = L"Remote object storage used bytes (total account quota not reported by S3)";
    auto s3ZhLocalized = format_remote_slot(scope, s3Report, false, true);
    assert(s3ZhLocalized.status_line.find(L"S3") != std::wstring::npos);
    assert(s3ZhLocalized.status_line.find(L"Remote object storage") == std::wstring::npos);
}

void test_wps_quota_normal_and_over_quota() {
    DualCapacityScope scope{};
    scope.mode = 3;
    scope.connected = true;
    scope.remote_backend = L"wps";

    // Normal WPS company quota
    SlotReport ok{};
    ok.valid = true;
    ok.state = L"ok";
    ok.backend = L"wps";
    ok.source = L"provider-quota";
    ok.detail = L"wps-company-quota";
    ok.has_total = true;
    ok.total = 100ULL * 1024ULL * 1024ULL * 1024ULL;
    ok.has_used = true;
    ok.used = 25ULL * 1024ULL * 1024ULL * 1024ULL;
    ok.has_free = true;
    ok.free = 75ULL * 1024ULL * 1024ULL * 1024ULL;
    ok.has_percent = true;
    ok.percent = 25.0;
    ok.collected_at = 1735000002ULL;
    assert(validate_slot_report(ok));

    auto vOk = format_remote_slot(scope, ok, false, true);
    assert(vOk.kind == SlotPresentationKind::QuotaBar);
    assert(vOk.title == L"WPS 365");
    assert(vOk.show_bar);
    assert(!vOk.is_over_quota);
    assert(!vOk.is_warning);
    assert(std::abs(vOk.bar_percent - 25.0) < 0.01);
    assert(vOk.percent_label == L"25.0%");
    assert(vOk.summary == L"25.0 GB / 100.0 GB");
    assert(vOk.detail.find(L"WPS 企业共享空间") != std::wstring::npos);

    // Over-quota WPS
    SlotReport over{};
    over.valid = true;
    over.state = L"ok";
    over.backend = L"wps";
    over.source = L"provider-quota";
    over.detail = L"wps-user-quota";
    over.has_total = true;
    over.total = 100ULL * 1024ULL * 1024ULL * 1024ULL;
    over.has_used = true;
    over.used = 150ULL * 1024ULL * 1024ULL * 1024ULL;
    over.has_free = true;
    over.free = 0;
    over.has_percent = true;
    over.percent = 150.0;
    over.collected_at = 1735000003ULL;
    assert(validate_slot_report(over));

    auto vOverZh = format_remote_slot(scope, over, false, true);
    assert(vOverZh.kind == SlotPresentationKind::QuotaBar);
    assert(vOverZh.show_bar);
    assert(vOverZh.is_over_quota);
    assert(std::abs(vOverZh.bar_percent - 100.0) < 0.01);
    assert(vOverZh.summary.find(L"超配额 50.0 GB") == 0);

    auto vOverEn = format_remote_slot(scope, over, false, false);
    assert(vOverEn.is_over_quota);
    assert(vOverEn.summary.find(L"Over quota by 50.0 GB") == 0);

    // High usage warning (>= 90%, not over quota)
    SlotReport warn = ok;
    warn.used = 92ULL * 1024ULL * 1024ULL * 1024ULL;
    warn.free = 8ULL * 1024ULL * 1024ULL * 1024ULL;
    warn.percent = 92.0;
    auto vWarn = format_remote_slot(scope, warn, false, true);
    assert(vWarn.show_bar);
    assert(vWarn.is_warning);
    assert(!vWarn.is_over_quota);
}

void test_sftp_volume_honest_reporting() {
    DualCapacityScope scope{};
    scope.mode = 1;
    scope.connected = true;
    scope.remote_backend = L"sftp";

    SlotReport sftp{};
    sftp.valid = true;
    sftp.state = L"ok";
    sftp.backend = L"sftp";
    sftp.source = L"sftp-volume";
    sftp.has_total = true;
    sftp.total = 1024ULL * 1024ULL * 1024ULL * 1024ULL; // 1.0 TB
    sftp.has_free = true;
    sftp.free = 400ULL * 1024ULL * 1024ULL * 1024ULL; // 400.0 GB
    sftp.collected_at = 1735000004ULL;
    assert(validate_slot_report(sftp));

    auto v = format_remote_slot(scope, sftp, false, true);
    assert(v.kind == SlotPresentationKind::SftpVolume);
    assert(v.title == L"SFTP");
    assert(!v.show_bar);
    assert(v.summary == L"可用 400.0 GB / 1.0 TB");
    assert(v.detail.find(L"非账户配额") != std::wstring::npos);
}

void test_dynamic_backend_titles() {
    assert(remote_backend_title(3, L"wps", true) == L"WPS 365");
    assert(remote_backend_title(3, L"wps", false) == L"WPS 365");
    assert(remote_backend_title(0, L"server", true) == L"CloudSync 服务");
    assert(remote_backend_title(0, L"local", true) == L"CloudSync 服务");
    assert(remote_backend_title(0, L"", false) == L"CloudSync Server");
    assert(remote_backend_title(1, L"webdav", true) == L"WebDAV");
    assert(remote_backend_title(1, L"sftp", true) == L"SFTP");
    assert(remote_backend_title(1, L"s3", true) == L"S3");
    assert(remote_backend_title(1, L"local", true) == L"目标目录");
    assert(remote_backend_title(1, L"ftp", false) == L"FTP");
    assert(remote_backend_title(2, L"restic", true) == L"Restic");
    assert(remote_backend_title(2, L"s3", true) == L"Restic");
    assert(remote_backend_title(2, L"", false) == L"Restic");
    assert(remote_backend_title(google_drive_mode, L"", true) == L"Google Drive");
    assert(remote_backend_title(google_drive_mode, L"", false) == L"Google Drive");
    assert(remote_backend_title(1, L"google-drive", true) == L"Google Drive");
    assert(remote_backend_title(1, L"google_drive", false) == L"Google Drive");
    assert(remote_backend_title(onedrive_mode, L"", true) == L"OneDrive");
    assert(remote_backend_title(onedrive_mode, L"", false) == L"OneDrive");
    assert(remote_backend_title(1, L"onedrive", true) == L"OneDrive");
    assert(local_slot_title(true) == L"本地磁盘");
    assert(local_slot_title(false) == L"Local disk");
    assert(local_slot_subtitle(true) == L"本地磁盘");
    assert(local_slot_subtitle(false) == L"Local disk");
}

void test_google_drive_mode5_dual_capacity() {
    constexpr std::uint64_t kGiB = 1024ULL * 1024ULL * 1024ULL;

    // 1) Routing & CLI planning with config path (NEVER passes tokens on CLI)
    DualCapacityScope scope{};
    scope.mode = google_drive_mode;
    scope.connected = true;
    scope.storage_config = L"C:\\Config\\google drive.json";
    scope.workspace_root = L"D:\\Workspaces\\GoogleDrive";

    auto plan = build_dual_query_plan(scope);
    assert(plan.remote.executable);
    assert(plan.remote.kind == RemoteQueryKind::StorageConfig);
    assert(!plan.remote.pass_cloudsync_token_env);
    assert(!plan.remote.pass_restic_password_env);
    assert(plan.remote.expected_backend == L"google-drive");
    assert(plan.remote.arguments == L"storage-usage --storage \"C:\\Config\\google drive.json\" --json");
    assert(plan.remote.arguments.find(L"token") == std::wstring::npos);
    assert(plan.remote.arguments.find(L"Bearer") == std::wstring::npos);
    assert(plan.local.executable);
    assert(plan.local.arguments == L"storage-usage --root \"D:\\Workspaces\\GoogleDrive\" --json");

    // Local disk report rendered simultaneously alongside every remote state
    SlotReport localOk{};
    localOk.valid = true;
    localOk.state = L"ok";
    localOk.backend = L"local";
    localOk.source = L"local-volume";
    localOk.has_total = true;
    localOk.total = 1000ULL * kGiB;
    localOk.has_used = true;
    localOk.used = 400ULL * kGiB;
    localOk.has_free = true;
    localOk.free = 600ULL * kGiB;
    localOk.has_percent = true;
    localOk.percent = 40.0;
    localOk.has_workspace = true;
    localOk.workspace = 5ULL * kGiB;
    localOk.collected_at = 1735100000ULL;
    assert(validate_slot_report(localOk));

    // 2) Finite My Drive quota (provider-quota) + simultaneous Local Disk slot
    {
        SlotReport myDrive{};
        myDrive.valid = true;
        myDrive.state = L"ok";
        myDrive.backend = L"google-drive";
        myDrive.source = L"provider-quota";
        myDrive.detail = L"google-drive-quota";
        myDrive.has_total = true;
        myDrive.total = 15ULL * kGiB;
        myDrive.has_used = true;
        myDrive.used = 6ULL * kGiB;
        myDrive.has_free = true;
        myDrive.free = 9ULL * kGiB;
        myDrive.has_percent = true;
        myDrive.percent = 40.0;
        myDrive.collected_at = 1735100001ULL;
        assert(validate_slot_report(myDrive));

        auto remoteZh = format_remote_slot(scope, myDrive, false, true);
        auto localZh = format_local_slot(true, localOk, false, true);
        assert(remoteZh.kind == SlotPresentationKind::QuotaBar);
        assert(remoteZh.title == L"Google Drive");
        assert(remoteZh.show_bar);
        assert(!remoteZh.is_over_quota);
        assert(!remoteZh.is_warning);
        assert(std::abs(remoteZh.bar_percent - 40.0) < 0.01);
        assert(remoteZh.percent_label == L"40.0%");
        assert(remoteZh.summary == L"6.0 GB / 15.0 GB");
        assert(remoteZh.detail.find(L"可用 9.0 GB") != std::wstring::npos);
        assert(remoteZh.detail.find(L"Google Drive 云端配额") != std::wstring::npos);
        assert(remoteZh.source_line == L"来源：Google Drive · 服务商配额");

        assert(localZh.kind == SlotPresentationKind::QuotaBar);
        assert(localZh.show_bar);
        assert(localZh.summary == L"400.0 GB / 1000.0 GB");
        assert(localZh.inline_meta == L"当前工作区 5.0 GB");

        auto combinedZh = build_combined_tooltip(remoteZh, localZh);
        assert(combinedZh.find(L"Google Drive") != std::wstring::npos);
        assert(combinedZh.find(L"本地磁盘") != std::wstring::npos);

        auto remoteEn = format_remote_slot(scope, myDrive, false, false);
        auto localEn = format_local_slot(true, localOk, false, false);
        assert(remoteEn.title == L"Google Drive");
        assert(remoteEn.summary == L"6.0 GB / 15.0 GB");
        assert(remoteEn.detail.find(L"9.0 GB free") != std::wstring::npos);
        assert(remoteEn.detail.find(L"Google Drive cloud quota") != std::wstring::npos);
        assert(remoteEn.source_line == L"Source: Google Drive · provider quota");
        assert(localEn.show_bar);
        assert(localEn.summary == L"400.0 GB / 1000.0 GB");
    }

    // 3) Unlimited Workspace / Shared Drive (workspace-usage, total_bytes == null -> no fake bar!)
    {
        SlotReport sharedDrive{};
        sharedDrive.valid = true;
        sharedDrive.state = L"ok";
        sharedDrive.backend = L"google-drive";
        sharedDrive.source = L"workspace-usage";
        sharedDrive.detail = L"google-drive-usage";
        sharedDrive.has_total = false;
        sharedDrive.has_used = true;
        sharedDrive.used = 42ULL * kGiB;
        sharedDrive.has_free = false;
        sharedDrive.has_percent = false;
        sharedDrive.collected_at = 1735100002ULL;
        assert(validate_slot_report(sharedDrive));

        auto remoteZh = format_remote_slot(scope, sharedDrive, false, true);
        auto localZh = format_local_slot(true, localOk, false, true);
        assert(remoteZh.kind == SlotPresentationKind::UsedOnly);
        assert(remoteZh.title == L"Google Drive");
        assert(!remoteZh.show_bar);
        assert(!remoteZh.is_over_quota);
        assert(!remoteZh.is_error);
        assert(remoteZh.summary == L"已用 42.0 GB（无总配额）");
        assert(remoteZh.status_line == L"Google Drive 已用空间统计");
        assert(remoteZh.source_line == L"来源：Google Drive · 对象/工作区已用统计");
        assert(localZh.show_bar);

        auto remoteEn = format_remote_slot(scope, sharedDrive, false, false);
        assert(remoteEn.kind == SlotPresentationKind::UsedOnly);
        assert(remoteEn.title == L"Google Drive");
        assert(!remoteEn.show_bar);
        assert(remoteEn.summary == L"Used 42.0 GB (no total quota)");
        assert(remoteEn.status_line == L"Google Drive storage usage");
    }

    // 4) Over-quota edge case (used > total accepted for provider-quota, clamped to 100%)
    {
        SlotReport overQuota{};
        overQuota.valid = true;
        overQuota.state = L"ok";
        overQuota.backend = L"google-drive";
        overQuota.source = L"provider-quota";
        overQuota.detail = L"google-drive-quota";
        overQuota.has_total = true;
        overQuota.total = 15ULL * kGiB;
        overQuota.has_used = true;
        overQuota.used = 18ULL * kGiB;
        overQuota.has_free = true;
        overQuota.free = 0;
        overQuota.has_percent = true;
        overQuota.percent = 120.0;
        overQuota.collected_at = 1735100003ULL;
        assert(validate_slot_report(overQuota));

        auto remoteZh = format_remote_slot(scope, overQuota, false, true);
        assert(remoteZh.kind == SlotPresentationKind::QuotaBar);
        assert(remoteZh.show_bar);
        assert(remoteZh.is_over_quota);
        assert(std::abs(remoteZh.bar_percent - 100.0) < 0.01);
        assert(remoteZh.percent_label == L"120.0%");
        assert(remoteZh.summary.find(L"超配额 3.0 GB") == 0);

        auto remoteEn = format_remote_slot(scope, overQuota, false, false);
        assert(remoteEn.is_over_quota);
        assert(std::abs(remoteEn.bar_percent - 100.0) < 0.01);
        assert(remoteEn.summary.find(L"Over quota by 3.0 GB") == 0);
        assert(remoteEn.inline_meta == L"Exceeds quota by 3.0 GB");
    }

    // 5) Missing config path -> honest unconfigured state; local slot stays executable
    {
        DualCapacityScope unconfigured = scope;
        unconfigured.storage_config.clear();

        auto uPlan = build_dual_query_plan(unconfigured);
        assert(!uPlan.remote.executable);
        assert(uPlan.remote.kind == RemoteQueryKind::None);
        assert(uPlan.remote.expected_backend == L"google-drive");
        assert(uPlan.remote.unavailable_reason_zh == L"请先选择 Google Drive 配置文件");
        assert(uPlan.remote.unavailable_reason_en == L"Select a Google Drive configuration file first");
        assert(uPlan.local.executable);

        SlotReport unconfReport{};
        unconfReport.state = L"unsupported";
        unconfReport.backend = L"google-drive";
        auto viewZh = format_remote_slot(unconfigured, unconfReport, false, true);
        auto viewEn = format_remote_slot(unconfigured, unconfReport, false, false);
        assert(viewZh.kind == SlotPresentationKind::Unavailable);
        assert(!viewZh.show_bar);
        assert(viewZh.detail == L"请先选择 Google Drive 配置文件");
        assert(viewEn.detail == L"Select a Google Drive configuration file first");
    }

    // 6) Auth failure (`quota-auth-failed` and `google-drive-auth`) -> honest error; local slot intact
    for (wchar_t const* authCode : {L"quota-auth-failed", L"google-drive-auth"}) {
        SlotReport authErr{};
        authErr.valid = true;
        authErr.collected_at = 1735100004ULL;
        authErr.state = L"error";
        authErr.backend = L"google-drive";
        authErr.detail = authCode;
        assert(validate_slot_report(authErr));

        auto viewZh = format_remote_slot(scope, authErr, false, true);
        auto viewEn = format_remote_slot(scope, authErr, false, false);
        auto localZh = format_local_slot(true, localOk, false, true);
        assert(viewZh.kind == SlotPresentationKind::Error);
        assert(viewZh.is_error);
        assert(!viewZh.show_bar);
        assert(viewZh.title == L"Google Drive");
        assert(viewZh.detail.find(L"重新登录") != std::wstring::npos);
        assert(viewEn.detail.find(L"Sign in again") != std::wstring::npos);
        assert(localZh.kind == SlotPresentationKind::QuotaBar);
        assert(localZh.show_bar);
    }
}

void test_onedrive_mode6_dual_capacity() {
    constexpr std::uint64_t kGiB = 1024ULL * 1024ULL * 1024ULL;
    constexpr std::uint64_t kTiB = 1024ULL * kGiB;

    // 1) Routing & CLI planning with config path (NEVER passes tokens on CLI)
    DualCapacityScope scope{};
    scope.mode = onedrive_mode;
    scope.connected = true;
    scope.storage_config = L"C:\\Config\\onedrive-personal.json";
    scope.workspace_root = L"D:\\Workspaces\\OneDrive";

    auto plan = build_dual_query_plan(scope);
    assert(plan.remote.executable);
    assert(plan.remote.kind == RemoteQueryKind::StorageConfig);
    assert(!plan.remote.pass_cloudsync_token_env);
    assert(!plan.remote.pass_restic_password_env);
    assert(plan.remote.expected_backend == L"onedrive");
    assert(plan.remote.arguments == L"storage-usage --storage \"C:\\Config\\onedrive-personal.json\" --json");
    assert(plan.remote.arguments.find(L"token") == std::wstring::npos);
    assert(plan.remote.arguments.find(L"Bearer") == std::wstring::npos);
    assert(plan.local.executable);
    assert(plan.local.arguments == L"storage-usage --root \"D:\\Workspaces\\OneDrive\" --json");

    SlotReport localOk{};
    localOk.valid = true;
    localOk.state = L"ok";
    localOk.backend = L"local";
    localOk.source = L"local-volume";
    localOk.has_total = true;
    localOk.total = 512ULL * kGiB;
    localOk.has_used = true;
    localOk.used = 256ULL * kGiB;
    localOk.has_free = true;
    localOk.free = 256ULL * kGiB;
    localOk.has_percent = true;
    localOk.percent = 50.0;
    localOk.has_workspace = true;
    localOk.workspace = 12ULL * kGiB;
    localOk.collected_at = 1735200000ULL;
    assert(validate_slot_report(localOk));

    // 2) OneDrive Personal quota (5 GB plan, near-full warning >= 90%) + over-quota edge case
    {
        SlotReport personal{};
        personal.valid = true;
        personal.state = L"ok";
        personal.backend = L"onedrive";
        personal.source = L"provider-quota";
        personal.detail = L"onedrive-quota";
        personal.has_total = true;
        personal.total = 5ULL * kGiB;
        personal.has_used = true;
        personal.used = static_cast<std::uint64_t>(4.6 * static_cast<double>(kGiB));
        personal.has_free = true;
        personal.free = personal.total - personal.used;
        personal.has_percent = true;
        personal.percent = 92.0;
        personal.collected_at = 1735200001ULL;
        assert(validate_slot_report(personal));

        auto remoteZh = format_remote_slot(scope, personal, false, true);
        auto localZh = format_local_slot(true, localOk, false, true);
        assert(remoteZh.kind == SlotPresentationKind::QuotaBar);
        assert(remoteZh.title == L"OneDrive");
        assert(remoteZh.show_bar);
        assert(remoteZh.is_warning);
        assert(!remoteZh.is_over_quota);
        assert(std::abs(remoteZh.bar_percent - 92.0) < 0.01);
        assert(remoteZh.detail.find(L"OneDrive 云端配额") != std::wstring::npos);
        assert(remoteZh.source_line == L"来源：OneDrive · 服务商配额");
        assert(localZh.kind == SlotPresentationKind::QuotaBar);
        assert(localZh.show_bar);

        // Personal over-quota (used > total, free == 0)
        SlotReport personalOver = personal;
        personalOver.used = 6ULL * kGiB;
        personalOver.free = 0;
        personalOver.percent = 120.0;
        assert(validate_slot_report(personalOver));
        auto overEn = format_remote_slot(scope, personalOver, false, false);
        assert(overEn.kind == SlotPresentationKind::QuotaBar);
        assert(overEn.show_bar);
        assert(overEn.is_over_quota);
        assert(std::abs(overEn.bar_percent - 100.0) < 0.01);
        assert(overEn.summary.find(L"Over quota by 1.0 GB") == 0);
    }

    // 3) OneDrive for Business quota (1 TB plan) + simultaneous Local Disk slot
    {
        SlotReport business{};
        business.valid = true;
        business.state = L"ok";
        business.backend = L"onedrive";
        business.source = L"provider-quota";
        business.detail = L"onedrive-quota";
        business.has_total = true;
        business.total = kTiB;
        business.has_used = true;
        business.used = 256ULL * kGiB;
        business.has_free = true;
        business.free = 768ULL * kGiB;
        business.has_percent = true;
        business.percent = 25.0;
        business.collected_at = 1735200002ULL;
        assert(validate_slot_report(business));

        auto remoteZh = format_remote_slot(scope, business, false, true);
        auto remoteEn = format_remote_slot(scope, business, false, false);
        auto localEn = format_local_slot(true, localOk, false, false);
        assert(remoteZh.kind == SlotPresentationKind::QuotaBar);
        assert(remoteZh.title == L"OneDrive");
        assert(remoteZh.summary == L"256.0 GB / 1.0 TB");
        assert(remoteZh.detail.find(L"可用 768.0 GB") != std::wstring::npos);

        assert(remoteEn.kind == SlotPresentationKind::QuotaBar);
        assert(remoteEn.title == L"OneDrive");
        assert(remoteEn.summary == L"256.0 GB / 1.0 TB");
        assert(remoteEn.detail.find(L"768.0 GB free") != std::wstring::npos);
        assert(remoteEn.detail.find(L"OneDrive cloud quota") != std::wstring::npos);
        assert(remoteEn.source_line == L"Source: OneDrive · provider quota");
        assert(localEn.kind == SlotPresentationKind::QuotaBar);
        assert(localEn.show_bar);
        assert(localEn.inline_meta == L"Workspace 12.0 GB");

        auto combinedEn = build_combined_tooltip(remoteEn, localEn);
        assert(combinedEn.find(L"OneDrive") != std::wstring::npos);
        assert(combinedEn.find(L"Local disk") != std::wstring::npos);
    }

    // 4) Missing total (workspace-usage, total_bytes == null -> honest used-only, no progress bar)
    {
        SlotReport usedOnly{};
        usedOnly.valid = true;
        usedOnly.state = L"ok";
        usedOnly.backend = L"onedrive";
        usedOnly.source = L"workspace-usage";
        usedOnly.detail = L"onedrive-usage";
        usedOnly.has_total = false;
        usedOnly.has_used = true;
        usedOnly.used = 18ULL * kGiB;
        usedOnly.has_free = false;
        usedOnly.has_percent = false;
        usedOnly.collected_at = 1735200003ULL;
        assert(validate_slot_report(usedOnly));

        auto remoteZh = format_remote_slot(scope, usedOnly, false, true);
        auto remoteEn = format_remote_slot(scope, usedOnly, false, false);
        assert(remoteZh.kind == SlotPresentationKind::UsedOnly);
        assert(!remoteZh.show_bar);
        assert(remoteZh.summary == L"已用 18.0 GB（无总配额）");
        assert(remoteZh.status_line == L"OneDrive 已用空间统计");
        assert(remoteEn.kind == SlotPresentationKind::UsedOnly);
        assert(!remoteEn.show_bar);
        assert(remoteEn.summary == L"Used 18.0 GB (no total quota)");
        assert(remoteEn.status_line == L"OneDrive storage usage");
    }

    // 5) Missing config path -> honest unconfigured state; local slot stays executable
    {
        DualCapacityScope unconfigured = scope;
        unconfigured.storage_config.clear();

        auto uPlan = build_dual_query_plan(unconfigured);
        assert(!uPlan.remote.executable);
        assert(uPlan.remote.kind == RemoteQueryKind::None);
        assert(uPlan.remote.expected_backend == L"onedrive");
        assert(uPlan.remote.unavailable_reason_zh == L"请先选择 OneDrive 配置文件");
        assert(uPlan.remote.unavailable_reason_en == L"Select a OneDrive configuration file first");
        assert(uPlan.local.executable);

        SlotReport unconfReport{};
        unconfReport.state = L"unsupported";
        unconfReport.backend = L"onedrive";
        auto viewZh = format_remote_slot(unconfigured, unconfReport, false, true);
        auto viewEn = format_remote_slot(unconfigured, unconfReport, false, false);
        assert(viewZh.kind == SlotPresentationKind::Unavailable);
        assert(!viewZh.show_bar);
        assert(viewZh.detail == L"请先选择 OneDrive 配置文件");
        assert(viewEn.detail == L"Select a OneDrive configuration file first");
    }

    // 6) Auth failure (`quota-auth-failed` and `onedrive-auth`) -> honest error; local slot intact
    for (wchar_t const* authCode : {L"quota-auth-failed", L"onedrive-auth"}) {
        SlotReport authErr{};
        authErr.valid = true;
        authErr.collected_at = 1735200004ULL;
        authErr.state = L"error";
        authErr.backend = L"onedrive";
        authErr.detail = authCode;
        assert(validate_slot_report(authErr));

        auto viewZh = format_remote_slot(scope, authErr, false, true);
        auto viewEn = format_remote_slot(scope, authErr, false, false);
        auto localZh = format_local_slot(true, localOk, false, true);
        assert(viewZh.kind == SlotPresentationKind::Error);
        assert(viewZh.is_error);
        assert(!viewZh.show_bar);
        assert(viewZh.title == L"OneDrive");
        assert(viewZh.detail.find(L"重新登录") != std::wstring::npos);
        assert(viewEn.detail.find(L"Sign in again") != std::wstring::npos);
        assert(localZh.kind == SlotPresentationKind::QuotaBar);
        assert(localZh.show_bar);
    }
}

void test_independent_generation_fences() {
    DualSlotFence fence{};
    auto r1 = fence.remote.begin();
    auto l1 = fence.local.begin();
    assert(fence.remote.accepts(r1));
    assert(fence.local.accepts(l1));

    // Invalidating remote must NOT invalidate local
    fence.invalidate_remote();
    assert(!fence.remote.accepts(r1));
    assert(fence.local.accepts(l1));

    // Starting a new remote request supersedes older remote request only
    auto r2 = fence.remote.begin();
    auto r3 = fence.remote.begin();
    assert(!fence.remote.accepts(r2));
    assert(fence.remote.accepts(r3));
    assert(fence.local.accepts(l1));

    // Invalidating local must NOT invalidate remote
    fence.invalidate_local();
    assert(!fence.local.accepts(l1));
    assert(fence.remote.accepts(r3));

    // Invalidating all rejects both
    auto l2 = fence.local.begin();
    fence.invalidate_all();
    assert(!fence.remote.accepts(r3));
    assert(!fence.local.accepts(l2));
}

void test_report_validation_and_quota_codes() {
    // Missing collected_at rejected
    SlotReport missingTime{};
    missingTime.valid = true;
    missingTime.state = L"ok";
    missingTime.backend = L"local";
    missingTime.source = L"local-volume";
    missingTime.has_total = true;
    missingTime.total = 100;
    missingTime.has_used = true;
    missingTime.used = 50;
    assert(!validate_slot_report(missingTime));

    // Local volume used > total rejected
    SlotReport badLocal = missingTime;
    badLocal.collected_at = 1735000000ULL;
    badLocal.used = 150;
    assert(!validate_slot_report(badLocal));

    // Remote volume used > total strictly rejected (unlike provider-quota over-quota)
    SlotReport badRemoteVol = badLocal;
    badRemoteVol.backend = L"server";
    badRemoteVol.source = L"remote-volume";
    assert(!validate_slot_report(badRemoteVol));

    // Error state must not carry fabricated byte counts
    SlotReport badErr{};
    badErr.valid = true;
    badErr.collected_at = 1735000000ULL;
    badErr.state = L"error";
    badErr.has_used = true;
    badErr.used = 123;
    assert(!validate_slot_report(badErr));

    // All fixed quota_messages.h + cloud-drive codes translate cleanly
    for (wchar_t const* code : {
             L"quota-credential", L"quota-auth-failed",
             L"wps-auth", L"wps-no-company",
             L"onedrive-auth", L"google-drive-auth",
             L"quota-access-denied", L"quota-timeout", L"quota-network",
             L"quota-connection-failed", L"quota-redirect", L"quota-rate-limit", L"quota-service",
             L"quota-identity", L"quota-config-invalid", L"quota-command",
             L"quota-unsupported", L"quota-truncated", L"quota-unavailable",
             L"sftp-requires-storage-config", L"wps-no-quota", L"quota-invalid"}) {
        assert(!translate_quota_code(code, true, false).empty());
        assert(!translate_quota_code(code, false, false).empty());
    }
    assert(translate_quota_code(L"CloudSync server remote volume", true, true) == L"CloudSync 服务端远端卷");
    assert(translate_quota_code(L"Remote object storage used bytes (total account quota not reported by S3)", true, true)
               .find(L"Remote object storage") == std::wstring::npos);
    assert(translate_quota_code(L"wps-company-quota", true, true) == L"WPS 企业共享空间");
    assert(translate_quota_code(L"wps-user-quota", false, true) == L"WPS user storage");
    assert(translate_quota_code(L"onedrive-quota", true, true) == L"OneDrive 云端配额");
    assert(translate_quota_code(L"onedrive-quota", false, true) == L"OneDrive cloud quota");
    assert(translate_quota_code(L"onedrive-usage", true, true) == L"OneDrive 已用空间统计");
    assert(translate_quota_code(L"onedrive-usage", false, true) == L"OneDrive storage usage");
    assert(translate_quota_code(L"google-drive-quota", true, true) == L"Google Drive 云端配额");
    assert(translate_quota_code(L"google-drive-quota", false, true) == L"Google Drive cloud quota");
    assert(translate_quota_code(L"google-drive-usage", true, true) == L"Google Drive 已用空间统计");
    assert(translate_quota_code(L"google-drive-usage", false, true) == L"Google Drive storage usage");
}

void test_automation_ids_and_formatting() {
    // Legacy AutomationIds preserved verbatim
    assert(std::wstring_view(automation_ids::details_expander) == L"SettingsStorageDetails");
    assert(std::wstring_view(automation_ids::refresh_sidebar) == L"CapacityRefreshButton");
    assert(std::wstring_view(automation_ids::refresh_panel) == L"PanelStorageRefresh");
    assert(std::wstring_view(automation_ids::summary_sidebar) == L"SettingsStorageSummary");
    assert(std::wstring_view(automation_ids::summary_panel) == L"PanelStorageSummary");

    // New DualCapacityRemote* / DualCapacityLocal* AutomationIds
    assert(std::wstring_view(automation_ids::remote_row).starts_with(L"DualCapacityRemote"));
    assert(std::wstring_view(automation_ids::remote_title).starts_with(L"DualCapacityRemote"));
    assert(std::wstring_view(automation_ids::remote_summary).starts_with(L"DualCapacityRemote"));
    assert(std::wstring_view(automation_ids::remote_bar).starts_with(L"DualCapacityRemote"));
    assert(std::wstring_view(automation_ids::local_row).starts_with(L"DualCapacityLocal"));
    assert(std::wstring_view(automation_ids::local_title).starts_with(L"DualCapacityLocal"));
    assert(std::wstring_view(automation_ids::local_summary).starts_with(L"DualCapacityLocal"));
    assert(std::wstring_view(automation_ids::local_bar).starts_with(L"DualCapacityLocal"));

    // Size formatting matches main.cpp::size_text
    assert(format_size(0) == L"0 B");
    assert(format_size(1023) == L"1023 B");
    assert(format_size(1024) == L"1.0 KB");
    assert(format_size(1536ULL * 1024ULL) == L"1.5 MB");
    assert(format_size(2ULL * 1024ULL * 1024ULL * 1024ULL) == L"2.0 GB");

    // Quote escaping handles trailing backslashes safely
    assert(quote_cli_arg(L"D:\\My Folder\\") == L"\"D:\\My Folder\\\\\"");
}

} // namespace

int main() {
    test_all_modes_remote_and_local_routing();
    test_local_independence_when_remote_disconnected_or_failed();
    test_s3_used_only_hides_fake_progress_bar();
    test_wps_quota_normal_and_over_quota();
    test_sftp_volume_honest_reporting();
    test_dynamic_backend_titles();
    test_google_drive_mode5_dual_capacity();
    test_onedrive_mode6_dual_capacity();
    test_independent_generation_fences();
    test_report_validation_and_quota_codes();
    test_automation_ids_and_formatting();
#if defined(CLOUDSYNC_VERIFY_WINUI_HEADERS) && CLOUDSYNC_VERIFY_WINUI_HEADERS
    dual_capacity_winui_verify::verify_winui_companion_helpers();
    std::cout << "dual_capacity_view_test (contract + real WinRT/WinUI 3 headers): ALL PASSED\n";
#else
    std::cout << "dual_capacity_view_test (pure C++20 contract): ALL PASSED\n";
#endif
    return 0;
}
