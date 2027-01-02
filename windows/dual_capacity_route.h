#pragma once
#ifndef CLOUDSYNC_DUAL_CAPACITY_ROUTE_H
#define CLOUDSYNC_DUAL_CAPACITY_ROUTE_H

// Pure C++20 constexpr dual-slot (Remote + Local Disk) storage capacity router,
// multi-mode CLI query plan builder, independent per-slot generation fence, and
// honest bilingual copy formatter.
//
// Design & Security Invariants:
// - Zero Win32, WinRT, WinUI, filesystem, or registry dependencies.
// - Local disk slot is completely independent of remote connection state: even
//   when disconnected or when remote quota fails/is unsupported, a valid local
//   workspace folder always yields an accurate local disk + workspace report.
// - Secrets (CLOUDSYNC_TOKEN, RESTIC_PASSWORD) are NEVER embedded in command
//   lines; RemoteQueryPlan flags indicate which environment variable carries
//   the secret to cloudsync.exe.
// - Never renders a synthetic progress bar when total_bytes is absent or zero
//   (e.g., S3 workspace-usage used-only reports or SFTP volume availability).

#include <algorithm>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <iomanip>
#include <sstream>
#include <string>
#include <string_view>
#include "connection_security_settings.h"

namespace dual_capacity {

namespace automation_ids {
inline constexpr wchar_t const* card = L"DualCapacityCard";
inline constexpr wchar_t const* summary_sidebar = L"SettingsStorageSummary";
inline constexpr wchar_t const* summary_panel = L"PanelStorageSummary";
inline constexpr wchar_t const* refresh_sidebar = L"CapacityRefreshButton";
inline constexpr wchar_t const* refresh_panel = L"PanelStorageRefresh";
inline constexpr wchar_t const* details_expander = L"SettingsStorageDetails";

inline constexpr wchar_t const* remote_row = L"DualCapacityRemoteRow";
inline constexpr wchar_t const* remote_icon = L"DualCapacityRemoteIcon";
inline constexpr wchar_t const* remote_title = L"DualCapacityRemoteTitle";
inline constexpr wchar_t const* remote_percent = L"DualCapacityRemotePercent";
inline constexpr wchar_t const* remote_summary = L"DualCapacityRemoteSummary";
inline constexpr wchar_t const* remote_bar = L"DualCapacityRemoteBar";
inline constexpr wchar_t const* remote_meta = L"DualCapacityRemoteMeta";
inline constexpr wchar_t const* remote_detail = L"DualCapacityRemoteDetail";
inline constexpr wchar_t const* remote_source = L"DualCapacityRemoteSource";

inline constexpr wchar_t const* local_row = L"DualCapacityLocalRow";
inline constexpr wchar_t const* local_icon = L"DualCapacityLocalIcon";
inline constexpr wchar_t const* local_title = L"DualCapacityLocalTitle";
inline constexpr wchar_t const* local_percent = L"DualCapacityLocalPercent";
inline constexpr wchar_t const* local_summary = L"DualCapacityLocalSummary";
inline constexpr wchar_t const* local_bar = L"DualCapacityLocalBar";
inline constexpr wchar_t const* local_workspace = L"DualCapacityLocalWorkspace";
inline constexpr wchar_t const* local_detail = L"DualCapacityLocalDetail";
inline constexpr wchar_t const* local_source = L"DualCapacityLocalSource";
inline constexpr wchar_t const* status_text = L"DualCapacityStatus";
} // namespace automation_ids

inline constexpr int google_drive_mode = 5;
inline constexpr int onedrive_mode = 6;

enum class Mode : std::int32_t {
    Unknown = -1,
    Server = 0,
    Direct = 1,
    Restic = 2,
    Wps = 3,
    GoogleDrive = google_drive_mode,
    OneDrive = onedrive_mode,
};

enum class RemoteQueryKind : std::uint8_t {
    None = 0,
    ServerApi = 1,
    StorageConfig = 2,
    ResticRepo = 3,
};

enum class SlotKind : std::uint8_t {
    Remote = 0,
    Local = 1,
};

enum class SlotPresentationKind : std::uint8_t {
    Loading = 0,
    Disconnected = 1,
    Connecting = 2,
    QuotaBar = 3,
    UsedOnly = 4,
    SftpVolume = 5,
    TotalOnly = 6,
    Unavailable = 7,
    Error = 8,
};

[[nodiscard]] constexpr Mode mode_from_int(int mode) noexcept {
    switch (mode) {
    case 0: return Mode::Server;
    case 1: return Mode::Direct;
    case 2: return Mode::Restic;
    case 3: return Mode::Wps;
    case google_drive_mode: return Mode::GoogleDrive;
    case onedrive_mode: return Mode::OneDrive;
    default: return Mode::Unknown;
    }
}

[[nodiscard]] constexpr RemoteQueryKind classify_remote_query_kind(
    int mode,
    bool has_server_url,
    bool has_storage_config,
    bool has_restic_repo) noexcept {
    switch (mode_from_int(mode)) {
    case Mode::Server:
        return has_server_url ? RemoteQueryKind::ServerApi : RemoteQueryKind::None;
    case Mode::Direct:
        return has_storage_config ? RemoteQueryKind::StorageConfig : RemoteQueryKind::None;
    case Mode::Restic:
        if (has_storage_config) return RemoteQueryKind::StorageConfig;
        if (has_restic_repo) return RemoteQueryKind::ResticRepo;
        return RemoteQueryKind::None;
    case Mode::Wps:
    case Mode::GoogleDrive:
    case Mode::OneDrive:
        return has_storage_config ? RemoteQueryKind::StorageConfig : RemoteQueryKind::None;
    case Mode::Unknown:
    default:
        return RemoteQueryKind::None;
    }
}

[[nodiscard]] constexpr bool remote_uses_token_env(RemoteQueryKind kind) noexcept {
    return kind == RemoteQueryKind::ServerApi;
}

[[nodiscard]] constexpr bool remote_uses_restic_password_env(int mode, RemoteQueryKind kind) noexcept {
    return mode == 2 && kind != RemoteQueryKind::None;
}

[[nodiscard]] constexpr bool local_slot_independent_of_remote(bool has_valid_workspace_root) noexcept {
    return has_valid_workspace_root;
}

[[nodiscard]] constexpr bool should_show_progress_bar(
    SlotKind /*slot*/,
    bool has_total,
    bool has_used,
    std::uint64_t total,
    std::wstring_view source) noexcept {
    if (!has_total || !has_used || total == 0) return false;
    if (source == L"sftp-volume" || source == L"workspace-usage") return false;
    return true;
}

[[nodiscard]] constexpr bool is_over_quota_usage(
    SlotKind slot,
    bool has_total,
    bool has_used,
    std::uint64_t total,
    std::uint64_t used,
    std::wstring_view source) noexcept {
    if (slot != SlotKind::Remote) return false;
    if (!has_total || !has_used || total == 0) return false;
    if (source == L"sftp-volume") return false;
    return used > total;
}

[[nodiscard]] constexpr std::wstring_view normalize_backend_for_mode(
    int mode,
    std::wstring_view backend) noexcept {
    if (!backend.empty()) return backend;
    switch (mode_from_int(mode)) {
    case Mode::Server: return L"server";
    case Mode::Restic: return L"restic";
    case Mode::Wps: return L"wps";
    case Mode::Direct: return L"direct";
    case Mode::GoogleDrive: return L"google-drive";
    case Mode::OneDrive: return L"onedrive";
    case Mode::Unknown:
    default: return L"";
    }
}

[[nodiscard]] constexpr std::wstring_view remote_backend_title(
    int mode,
    std::wstring_view backend,
    bool zh) noexcept {
    if (mode == 3) {
        return L"WPS 365";
    }
    if (mode == 0) {
        return zh ? L"CloudSync 服务" : L"CloudSync Server";
    }
    if (mode == 2) {
        return L"Restic";
    }
    if (mode == google_drive_mode) {
        return L"Google Drive";
    }
    if (mode == onedrive_mode) {
        return L"OneDrive";
    }
    auto b = normalize_backend_for_mode(mode, backend);
    if (b == L"google-drive" || b == L"google_drive") {
        return L"Google Drive";
    }
    if (b == L"onedrive") {
        return L"OneDrive";
    }
    if (b == L"wps") {
        return L"WPS 365";
    }
    if (b == L"server" || b == L"cloudsync-server") {
        return zh ? L"CloudSync 服务" : L"CloudSync Server";
    }
    if (b == L"webdav") {
        return L"WebDAV";
    }
    if (b == L"sftp") {
        return L"SFTP";
    }
    if (b == L"s3") {
        return L"S3";
    }
    if (b == L"restic") {
        return L"Restic";
    }
    if (b == L"ftp") {
        return L"FTP";
    }
    if (b == L"ftps") {
        return L"FTPS";
    }
    if (b == L"local") {
        return zh ? L"目标目录" : L"Target Folder";
    }
    return zh ? L"云端空间" : L"Cloud space";
}

[[nodiscard]] constexpr std::wstring_view local_slot_title(bool zh) noexcept {
    return zh ? L"本地磁盘" : L"Local disk";
}

[[nodiscard]] constexpr std::wstring_view local_slot_subtitle(bool zh) noexcept {
    return zh ? L"本地磁盘" : L"Local disk";
}

[[nodiscard]] constexpr bool valid_cli_arg_chars(std::wstring_view value) noexcept {
    if (value.empty() || value.size() > 32000) return false;
    for (wchar_t ch : value) {
        if (ch == L'\0' || ch == L'\r' || ch == L'\n' || ch == L'"') return false;
    }
    return true;
}

[[nodiscard]] constexpr bool valid_http_server_url(std::wstring_view url) noexcept {
    if (!valid_cli_arg_chars(url)) return false;
    std::size_t prefixLen = 0;
    if (url.size() > 8 && url.substr(0, 8) == L"https://") {
        prefixLen = 8;
    } else if (url.size() > 7 && url.substr(0, 7) == L"http://") {
        prefixLen = 7;
    } else {
        return false;
    }
    if (url.size() <= prefixLen) return false;
    for (wchar_t ch : url) {
        if (ch <= 0x20 || ch == 0x7F) return false;
    }
    return true;
}

// Independent generation + request fence for a single slot so slow remote
// queries or remote disconnects never invalidate local disk refreshes.
struct SlotFence {
    std::uint64_t generation = 0;
    std::uint64_t request = 0;

    struct Token {
        std::uint64_t generation = 0;
        std::uint64_t request = 0;
        constexpr bool operator==(Token const&) const noexcept = default;
    };

    constexpr void invalidate() noexcept {
        ++generation;
        ++request;
    }

    [[nodiscard]] constexpr Token begin() noexcept {
        return Token{generation, ++request};
    }

    [[nodiscard]] constexpr bool accepts(Token t) const noexcept {
        return generation == t.generation && request == t.request;
    }
};

struct DualSlotFence {
    SlotFence remote{};
    SlotFence local{};

    constexpr void invalidate_remote() noexcept { remote.invalidate(); }
    constexpr void invalidate_local() noexcept { local.invalidate(); }
    constexpr void invalidate_all() noexcept {
        remote.invalidate();
        local.invalidate();
    }
};

struct DualCapacityScope {
    int mode = -1;
    bool connected = false;
    bool connecting = false;
    std::wstring workspace_root;
    std::wstring state_dir;
    std::wstring server_url;
    std::wstring storage_config;
    std::wstring restic_repo;
    std::wstring remote_backend;
    ::connection_security_ui::Settings server_security{};
};

// The optional Native capacity IPC suffix follows the common settings order.
[[nodiscard]] inline std::uint8_t native_security_mask(::connection_security_ui::Settings const& settings) noexcept{
    std::uint8_t mask=0;
    for(std::size_t i=0;i<settings.flags.size();++i)
        if(settings.flags[i])mask=static_cast<std::uint8_t>(mask|(1u<<i));
    return mask;
}

[[nodiscard]] inline bool has_saved_remote_config(DualCapacityScope const& scope) noexcept {
    const bool has_server = valid_http_server_url(scope.server_url);
    const bool has_config = valid_cli_arg_chars(scope.storage_config);
    const bool has_repo = valid_cli_arg_chars(scope.restic_repo);
    return classify_remote_query_kind(scope.mode, has_server, has_config, has_repo) != RemoteQueryKind::None;
}

struct RemoteQueryPlan {
    RemoteQueryKind kind = RemoteQueryKind::None;
    bool executable = false;
    bool pass_cloudsync_token_env = false;
    bool pass_restic_password_env = false;
    std::wstring arguments;
    std::wstring expected_backend;
    std::wstring config_path;
    std::wstring unavailable_reason_zh;
    std::wstring unavailable_reason_en;
};

struct LocalQueryPlan {
    bool executable = false;
    bool allow_ipc = true;
    std::wstring workspace_root;
    std::wstring arguments;
};

struct DualQueryPlan {
    RemoteQueryPlan remote;
    LocalQueryPlan local;
};

struct SlotReport {
    std::wstring state = L"unknown";
    std::wstring backend;
    std::wstring source;
    std::wstring detail;
    std::wstring error;
    bool valid = false;
    bool has_total = false;
    bool has_used = false;
    bool has_free = false;
    bool has_percent = false;
    bool has_workspace = false;
    std::uint64_t total = 0;
    std::uint64_t used = 0;
    std::uint64_t free = 0;
    std::uint64_t workspace = 0;
    std::uint64_t collected_at = 0;
    double percent = 0.0;
};

struct SlotDisplayModel {
    SlotPresentationKind kind = SlotPresentationKind::Unavailable;
    std::wstring title;
    std::wstring percent_label;
    std::wstring summary;
    std::wstring inline_meta;
    std::wstring detail;
    std::wstring source_line;
    std::wstring status_line;
    std::wstring tooltip;
    bool show_bar = false;
    double bar_percent = 0.0;
    bool is_over_quota = false;
    bool is_warning = false;
    bool is_error = false;
    bool is_loading = false;
    bool is_muted = false;
};

[[nodiscard]] inline std::wstring quote_cli_arg(std::wstring_view value) {
    std::wstring out;
    out.reserve(value.size() + 4);
    out.push_back(L'"');
    std::size_t backslashes = 0;
    for (wchar_t ch : value) {
        if (ch == L'\\') {
            ++backslashes;
        } else if (ch == L'"') {
            out.append(backslashes * 2 + 1, L'\\');
            out.push_back(L'"');
            backslashes = 0;
        } else {
            out.append(backslashes, L'\\');
            out.push_back(ch);
            backslashes = 0;
        }
    }
    out.append(backslashes * 2, L'\\');
    out.push_back(L'"');
    return out;
}

[[nodiscard]] inline RemoteQueryPlan build_remote_query_plan(
    DualCapacityScope const& scope,
    bool require_connected = true) {
    RemoteQueryPlan plan{};
    plan.expected_backend = std::wstring(normalize_backend_for_mode(scope.mode, scope.remote_backend));

    const bool has_server = valid_http_server_url(scope.server_url);
    const bool has_config = valid_cli_arg_chars(scope.storage_config);
    const bool has_repo = valid_cli_arg_chars(scope.restic_repo);
    const auto classified = classify_remote_query_kind(scope.mode, has_server, has_config, has_repo);

    if (require_connected && !scope.connected) {
        if (scope.connecting) {
            plan.unavailable_reason_zh = L"连接后自动刷新";
            plan.unavailable_reason_en = L"Waiting for connection";
        } else if (classified != RemoteQueryKind::None) {
            plan.unavailable_reason_zh = L"点击右上角刷新可查询云端空间";
            plan.unavailable_reason_en = L"Click refresh to check cloud space";
        } else {
            plan.unavailable_reason_zh = L"连接后自动刷新";
            plan.unavailable_reason_en = L"Refreshes when connected";
        }
        return plan;
    }

    plan.kind = classified;

    switch (plan.kind) {
    case RemoteQueryKind::ServerApi:
        // Security invariant: token is passed ONLY via CLOUDSYNC_TOKEN env var.
        plan.executable = true;
        plan.pass_cloudsync_token_env = true;
        plan.arguments = L"storage-usage --server " + quote_cli_arg(scope.server_url) + L" --json";
        if(scope.server_security!=::connection_security_ui::Settings{})
            plan.arguments+=::connection_security_ui::native_cli_arguments(scope.server_security);
        if (plan.expected_backend.empty()) plan.expected_backend = L"server";
        break;
    case RemoteQueryKind::StorageConfig:
        plan.executable = true;
        plan.pass_restic_password_env = remote_uses_restic_password_env(scope.mode, plan.kind);
        plan.config_path = scope.storage_config;
        plan.arguments = L"storage-usage --storage " + quote_cli_arg(scope.storage_config);
        if ((scope.mode == 3 || plan.expected_backend == L"wps") && valid_cli_arg_chars(scope.state_dir)) {
            plan.arguments += L" --state " + quote_cli_arg(scope.state_dir);
        }
        plan.arguments += L" --json";
        break;
    case RemoteQueryKind::ResticRepo:
        // Security invariant: password is passed ONLY via RESTIC_PASSWORD env var.
        plan.executable = true;
        plan.pass_restic_password_env = true;
        plan.arguments = L"storage-usage --restic-repo " + quote_cli_arg(scope.restic_repo) + L" --json";
        if (plan.expected_backend.empty()) plan.expected_backend = L"restic";
        break;
    case RemoteQueryKind::None:
    default:
        plan.executable = false;
        if (scope.mode == 0) {
            plan.unavailable_reason_zh = L"未配置有效的 CloudSync 服务地址。";
            plan.unavailable_reason_en = L"No valid CloudSync server URL configured.";
        } else if (scope.mode == 2) {
            plan.unavailable_reason_zh = L"未配置 Restic 仓库或存储配置。";
            plan.unavailable_reason_en = L"No Restic repository or storage configuration set.";
        } else if (scope.mode == google_drive_mode) {
            plan.unavailable_reason_zh = L"请先选择 Google Drive 配置文件";
            plan.unavailable_reason_en = L"Select a Google Drive configuration file first";
        } else if (scope.mode == onedrive_mode) {
            plan.unavailable_reason_zh = L"请先选择 OneDrive 配置文件";
            plan.unavailable_reason_en = L"Select a OneDrive configuration file first";
        } else {
            plan.unavailable_reason_zh = L"未配置有效的远端存储配置文件。";
            plan.unavailable_reason_en = L"No valid remote storage configuration file set.";
        }
        break;
    }
    return plan;
}

[[nodiscard]] inline LocalQueryPlan build_local_query_plan(std::wstring_view workspace_root) {
    LocalQueryPlan plan{};
    if (!valid_cli_arg_chars(workspace_root)) {
        plan.executable = false;
        plan.allow_ipc = false;
        return plan;
    }
    plan.executable = true;
    plan.allow_ipc = true;
    plan.workspace_root = std::wstring(workspace_root);
    plan.arguments = L"storage-usage --root " + quote_cli_arg(workspace_root) + L" --json";
    return plan;
}

[[nodiscard]] inline DualQueryPlan build_dual_query_plan(
    DualCapacityScope const& scope,
    bool require_connected_for_remote = true) {
    DualQueryPlan plan{};
    plan.remote = build_remote_query_plan(scope, require_connected_for_remote);
    plan.local = build_local_query_plan(scope.workspace_root);
    return plan;
}

[[nodiscard]] inline std::wstring format_size(std::uint64_t bytes) {
    double value = static_cast<double>(bytes);
    constexpr wchar_t const* units[] = {L"B", L"KB", L"MB", L"GB", L"TB", L"PB"};
    std::size_t unit = 0;
    while (value >= 1024.0 && unit < 5) {
        value /= 1024.0;
        ++unit;
    }
    std::wostringstream stream;
    stream << std::fixed << std::setprecision(unit ? 1 : 0) << value << L" " << units[unit];
    return stream.str();
}

[[nodiscard]] inline std::wstring cap_copy(std::wstring_view text, std::size_t limit = 240) {
    if (text.size() <= limit) return std::wstring(text);
    std::wstring out(text.substr(0, limit));
    while (!out.empty() && (out.back() == L'\r' || out.back() == L'\n')) {
        out.pop_back();
    }
    out.push_back(L'\u2026');
    return out;
}

// Mirrors windows/quota_messages.h fixed code translation with zero raw provider
// payload leakage.
[[nodiscard]] inline std::wstring translate_quota_code(
    std::wstring_view code,
    bool zh,
    bool success) {
    if (success) {
        if (code == L"wps-company-quota") return zh ? L"WPS 企业共享空间" : L"WPS company storage";
        if (code == L"wps-user-quota") return zh ? L"WPS 用户空间" : L"WPS user storage";
        if (code == L"onedrive-quota") return zh ? L"OneDrive 云端配额" : L"OneDrive cloud quota";
        if (code == L"onedrive-usage") return zh ? L"OneDrive 已用空间统计" : L"OneDrive storage usage";
        if (code == L"google-drive-quota") return zh ? L"Google Drive 云端配额" : L"Google Drive cloud quota";
        if (code == L"google-drive-usage") return zh ? L"Google Drive 已用空间统计" : L"Google Drive storage usage";
        if (code == L"webdav-quota") return zh ? L"WebDAV 配额" : L"WebDAV quota";
        if (code == L"sftp-filesystem") return zh ? L"SFTP 远端文件系统卷" : L"SFTP remote filesystem volume";
        if (code == L"server-quota") return zh ? L"CloudSync 服务端配额" : L"CloudSync server quota";
        if (code == L"s3-usage") return zh ? L"S3 对象存储统计" : L"S3 object storage usage";
        if (code == L"restic-usage") return zh ? L"Restic 仓库统计" : L"Restic repository usage";
        if (code == L"CloudSync server remote volume") {
            return zh ? L"CloudSync 服务端远端卷" : L"CloudSync server remote volume";
        }
        if (code.starts_with(L"Remote object storage used bytes")) {
            return zh ? L"S3 远端对象已用统计（不含账户总配额）" : L"Remote object storage used bytes (total quota not reported)";
        }
        return {};
    }
    if (code == L"quota-credential") {
        return zh ? L"无法读取已保存的凭据，请检查连接设置。" : L"Saved credentials unavailable. Check connection settings.";
    }
    if (code == L"quota-auth-failed") {
        return zh ? L"远端身份验证已失效，请重新登录。" : L"Remote authentication expired. Sign in again.";
    }
    if (code == L"onedrive-auth") {
        return zh ? L"OneDrive 登录已失效，请重新登录。" : L"OneDrive sign-in expired. Sign in again.";
    }
    if (code == L"google-drive-auth") {
        return zh ? L"Google Drive 登录已失效，请重新登录。" : L"Google Drive sign-in expired. Sign in again.";
    }
    if (code == L"wps-auth") {
        return zh ? L"WPS 登录已失效，请重新登录。" : L"WPS sign-in expired. Sign in again.";
    }
    if (code == L"wps-no-company") {
        return zh ? L"WPS 账号未提供企业 ID，无法查询企业配额。" : L"No company ID for this WPS account.";
    }
    if (code == L"quota-access-denied") {
        return zh ? L"当前账号无权查看远端配额。" : L"Permission to view remote quota denied.";
    }
    if (code == L"quota-timeout") {
        return zh ? L"远端容量查询超时，请稍后刷新。" : L"Remote storage query timed out. Refresh to retry.";
    }
    if (code == L"quota-network" || code == L"quota-connection-failed") {
        return zh ? L"无法连接远端容量服务，请检查网络。" : L"Cannot connect to the remote storage service.";
    }
    if (code == L"quota-redirect") {
        return zh ? L"配额查询重定向被连接安全策略拒绝，或跳转后未取得有效配额。" : L"Quota redirect blocked by connection policy or did not return valid quota.";
    }
    if (code == L"quota-rate-limit") {
        return zh ? L"服务端限制了查询频率，请稍后刷新。" : L"Too many capacity requests. Try again later.";
    }
    if (code == L"quota-service") {
        return zh ? L"远端容量服务暂时不可用。" : L"Remote storage service temporarily unavailable.";
    }
    if (code == L"quota-identity") {
        return zh ? L"SFTP 主机身份与保存的指纹不符。" : L"SFTP host identity could not be verified.";
    }
    if (code == L"quota-config-invalid") {
        return zh ? L"无法读取容量查询配置，请检查存储设置。" : L"Invalid storage configuration.";
    }
    if (code == L"quota-command") {
        return zh ? L"容量查询程序执行失败，请检查连接配置。" : L"Capacity command failed. Check connection settings.";
    }
    if (code == L"quota-unsupported") {
        return zh ? L"服务端未提供容量查询能力。" : L"Server does not report capacity.";
    }
    if (code == L"quota-truncated") {
        return zh ? L"远端对象数量过多，容量统计已截断。" : L"Too many remote objects; usage count was truncated.";
    }
    if (code == L"quota-unavailable") {
        return zh ? L"远端存储暂未提供空间配额。" : L"Remote storage quota is currently unavailable.";
    }
    if (code == L"sftp-requires-storage-config") {
        return zh ? L"SFTP 容量查询需要有效的存储配置文件。" : L"SFTP capacity query requires a storage configuration file.";
    }
    if (code == L"wps-no-quota") {
        return zh ? L"WPS 未返回可核实的空间用量。" : L"WPS did not report usable quota values.";
    }
    if (code == L"quota-invalid") {
        return zh ? L"容量响应不完整或格式错误。" : L"Incomplete or invalid capacity response.";
    }
    if (code.starts_with(L"Remote volume usage is unavailable")) {
        return zh ? L"无法获取远端服务器卷容量。" : L"Remote volume usage is unavailable.";
    }
    if (code.starts_with(L"Local volume usage is unavailable")) {
        return zh ? L"无法获取本地磁盘卷容量。" : L"Local volume usage is unavailable.";
    }
    if (code.find(L"does not expose a standard storage quota") != std::wstring_view::npos) {
        return zh ? L"此存储后端未提供标准空间配额接口。" : L"This backend does not expose a standard storage quota.";
    }
    return {};
}

// 100% compatible with capacity_values_valid() in windows/main.cpp.
[[nodiscard]] inline bool validate_slot_report(SlotReport const& c) noexcept {
    if (!c.valid || !c.collected_at) return false;
    if (c.state == L"unknown" || c.state == L"unsupported" || c.state == L"error") {
        return !c.has_total && !c.has_used && !c.has_free && !c.has_percent;
    }
    if (c.state != L"ok") return false;
    if (c.source == L"sftp-volume") {
        return c.backend == L"sftp" && c.has_total && c.has_free && c.free <= c.total &&
               !c.has_used && !c.has_percent && !c.has_workspace;
    }
    if (!(c.source == L"local-volume" || c.source == L"remote-volume" || c.source == L"provider-quota" || c.source == L"workspace-usage")) {
        return false;
    }
    if ((c.has_free || c.has_percent) && !c.has_total) return false;
    if (c.has_total && c.has_free && c.free > c.total) return false;
    if (c.has_total && c.has_used) {
        if ((c.source == L"local-volume" || c.source == L"remote-volume") && c.used > c.total) return false;
        if (c.has_free && c.free != (c.total >= c.used ? c.total - c.used : 0)) return false;
    }
    if (c.has_percent) {
        if (!c.has_used || !std::isfinite(c.percent) || c.percent < 0.0) return false;
        double expected = c.total ? (100.0 * static_cast<double>(c.used) / static_cast<double>(c.total)) : 0.0;
        if (!c.total && c.used != 0) return false;
        if (std::abs(c.percent - expected) > 0.02) return false;
    }
    return c.has_used || c.has_free || c.has_total || c.has_workspace;
}

[[nodiscard]] inline std::wstring format_source_label(
    std::wstring_view backend,
    std::wstring_view source,
    bool zh) {
    if (backend == L"local" && source == L"local-volume") {
        return zh ? L"来源：本机磁盘卷" : L"Source: Local disk volume";
    }
    if ((backend == L"server" || backend == L"cloudsync-server") && source == L"remote-volume") {
        return zh ? L"来源：CloudSync 服务端卷" : L"Source: CloudSync server volume";
    }
    auto b_label = [&]() -> std::wstring {
        if (backend == L"wps") return L"WPS 365";
        if (backend == L"google-drive" || backend == L"google_drive") return L"Google Drive";
        if (backend == L"onedrive") return L"OneDrive";
        if (backend == L"server" || backend == L"cloudsync-server") return zh ? L"CloudSync 服务" : L"CloudSync Server";
        if (backend == L"webdav") return L"WebDAV";
        if (backend == L"sftp") return L"SFTP";
        if (backend == L"s3") return zh ? L"S3 对象存储" : L"S3 object storage";
        if (backend == L"restic") return L"Restic";
        if (backend == L"local") return zh ? L"本机磁盘" : L"Local disk";
        if (backend == L"ftp") return L"FTP";
        if (backend == L"ftps") return L"FTPS";
        return backend.empty() ? (zh ? L"存储后端" : L"Storage") : std::wstring(backend);
    };
    auto s_label = [&]() -> std::wstring {
        if (source == L"local-volume") return zh ? L"本机磁盘卷" : L"local disk volume";
        if (source == L"remote-volume") return zh ? L"远端服务器卷" : L"remote server volume";
        if (source == L"provider-quota") return zh ? L"服务商配额" : L"provider quota";
        if (source == L"workspace-usage") return zh ? L"对象/工作区已用统计" : L"object/workspace usage";
        if (source == L"sftp-volume") return zh ? L"远端文件系统卷" : L"remote filesystem volume";
        return source.empty() ? (zh ? L"后端报告" : L"backend report") : std::wstring(source);
    };
    if (source == L"none" || (backend.empty() && source.empty())) return {};
    return (zh ? L"来源：" : L"Source: ") + b_label() + L" \u00b7 " + s_label();
}

[[nodiscard]] inline std::wstring format_percent_1dp(double value) {
    std::wostringstream s;
    s << std::fixed << std::setprecision(1) << value << L"%";
    return s.str();
}

[[nodiscard]] inline std::wstring build_slot_tooltip(SlotDisplayModel const& m) {
    std::wstring tip = m.title;
    if (!m.summary.empty()) {
        if (!tip.empty()) tip += L"\n";
        tip += m.summary;
    }
    if (!m.inline_meta.empty()) {
        tip += L"\n" + m.inline_meta;
    }
    if (!m.detail.empty()) {
        tip += L"\n" + m.detail;
    }
    if (!m.source_line.empty()) {
        tip += L"\n" + m.source_line;
    }
    if (!m.status_line.empty()) {
        tip += L"\n" + m.status_line;
    }
    return tip;
}

[[nodiscard]] inline SlotDisplayModel format_remote_slot(
    DualCapacityScope const& scope,
    SlotReport const& report,
    bool loading,
    bool zh) {
    SlotDisplayModel out{};
    const auto effective_backend = !report.backend.empty()
        ? std::wstring_view(report.backend)
        : normalize_backend_for_mode(scope.mode, scope.remote_backend);
    out.title = std::wstring(remote_backend_title(scope.mode, effective_backend, zh));

    if (loading) {
        out.kind = SlotPresentationKind::Loading;
        out.is_loading = true;
        out.summary = zh ? L"正在查询云端空间…" : L"Checking cloud space…";
        out.tooltip = build_slot_tooltip(out);
        return out;
    }

    const bool has_probe_outcome =
        report.state == L"ok" || report.state == L"error" || report.state == L"unsupported" ||
        !report.detail.empty() || !report.error.empty();

    if (report.state == L"disconnected" || (!scope.connected && !scope.connecting && !has_probe_outcome)) {
        out.kind = SlotPresentationKind::Disconnected;
        out.is_muted = true;
        if (has_saved_remote_config(scope)) {
            out.summary = zh ? L"点击右上角刷新可查询云端空间" : L"Click refresh to check cloud space";
        } else {
            out.summary = zh ? L"连接后自动刷新" : L"Refreshes when connected";
        }
        out.tooltip = build_slot_tooltip(out);
        return out;
    }

    if (report.state == L"connecting" || (!scope.connected && scope.connecting && !has_probe_outcome)) {
        out.kind = SlotPresentationKind::Connecting;
        out.is_muted = true;
        out.summary = zh ? L"连接后自动刷新" : L"Waiting for connection";
        out.tooltip = build_slot_tooltip(out);
        return out;
    }

    out.source_line = format_source_label(effective_backend, report.source, zh);

    if (report.state == L"ok") {
        if (report.source == L"sftp-volume" && report.has_total && report.has_free) {
            out.kind = SlotPresentationKind::SftpVolume;
            out.show_bar = false;
            out.summary = zh
                ? (L"可用 " + format_size(report.free) + L" / " + format_size(report.total))
                : (format_size(report.free) + L" free / " + format_size(report.total));
            out.detail = zh
                ? L"远端文件系统卷（非账户配额）"
                : L"Remote filesystem volume (not an account quota)";
            out.tooltip = build_slot_tooltip(out);
            return out;
        }

        if (should_show_progress_bar(SlotKind::Remote, report.has_total, report.has_used, report.total, report.source)) {
            out.kind = SlotPresentationKind::QuotaBar;
            out.show_bar = true;
            const double reported_pct = report.has_percent
                ? report.percent
                : (100.0 * static_cast<double>(report.used) / static_cast<double>(report.total));
            out.bar_percent = std::clamp(reported_pct, 0.0, 100.0);
            out.percent_label = format_percent_1dp(reported_pct);
            out.is_over_quota = is_over_quota_usage(
                SlotKind::Remote, report.has_total, report.has_used, report.total, report.used, report.source);
            out.is_warning = !out.is_over_quota && (out.bar_percent >= 90.0);

            std::wstring base = format_size(report.used) + L" / " + format_size(report.total);
            if (out.is_over_quota) {
                const auto excess = report.used - report.total;
                out.summary = (zh ? L"超配额 " : L"Over quota by ") + format_size(excess) + L" \u00b7 " + base;
                out.inline_meta = (zh ? L"超出配额 " : L"Exceeds quota by ") + format_size(excess);
            } else {
                out.summary = std::move(base);
            }

            std::wstring detail = report.has_free
                ? (zh ? (L"可用 " + format_size(report.free)) : (format_size(report.free) + L" free"))
                : (zh ? L"未报告可用空间" : L"Free space not reported");
            if (!report.detail.empty()) {
                auto translated = translate_quota_code(report.detail, zh, true);
                if (!translated.empty()) {
                    detail += L" \u00b7 " + translated;
                    if (out.inline_meta.empty()) out.inline_meta = translated;
                } else {
                    out.status_line = cap_copy(report.detail, 240);
                }
            }
            out.detail = std::move(detail);
            out.tooltip = build_slot_tooltip(out);
            return out;
        }

        if (report.has_used && (!report.has_total || report.total == 0)) {
            // Honest used-only display (e.g. S3 object storage source == "workspace-usage", total_bytes == null).
            // Never render a fake progress bar!
            out.kind = SlotPresentationKind::UsedOnly;
            out.show_bar = false;
            out.summary = zh
                ? (L"已用 " + format_size(report.used) + L"（无总配额）")
                : (L"Used " + format_size(report.used) + L" (no total quota)");
            out.detail = zh
                ? L"仅统计远端已用空间，未报告总配额上限。"
                : L"Reports remote used bytes only without a total quota.";
            if (!report.detail.empty()) {
                auto translated = translate_quota_code(report.detail, zh, true);
                if (!translated.empty()) {
                    out.status_line = std::move(translated);
                } else {
                    out.status_line = cap_copy(report.detail, 240);
                }
            }
            out.tooltip = build_slot_tooltip(out);
            return out;
        }

        if (report.has_total && !report.has_used) {
            out.kind = SlotPresentationKind::TotalOnly;
            out.show_bar = false;
            out.summary = zh
                ? (L"总容量 " + format_size(report.total) + L"（未报告已用）")
                : (L"Total " + format_size(report.total) + L" (used not reported)");
            out.detail = report.has_free
                ? (zh ? (L"可用 " + format_size(report.free)) : (format_size(report.free) + L" free"))
                : (zh ? L"未报告已用或可用空间。" : L"Used and free space were not reported.");
            out.tooltip = build_slot_tooltip(out);
            return out;
        }

        out.kind = SlotPresentationKind::Unavailable;
        out.is_muted = true;
        out.summary = zh ? L"云端空间不可用" : L"Cloud space unavailable";
        out.detail = zh ? L"未返回可核实的容量数据。" : L"Backend did not report verifiable usage data.";
        out.tooltip = build_slot_tooltip(out);
        return out;
    }

    if (report.state == L"unsupported" || report.state == L"unknown") {
        out.kind = SlotPresentationKind::Unavailable;
        out.is_muted = true;
        out.summary = (report.state == L"unsupported")
            ? (zh ? L"暂不支持配额查询" : L"Quota unavailable")
            : (zh ? L"云端空间暂不可用" : L"Cloud space unavailable");
        auto translated = translate_quota_code(report.detail, zh, false);
        if (!translated.empty()) {
            out.detail = std::move(translated);
        } else if (!report.detail.empty()) {
            out.detail = cap_copy(report.detail, 240);
        } else if (scope.mode == google_drive_mode && !valid_cli_arg_chars(scope.storage_config)) {
            out.detail = zh ? L"请先选择 Google Drive 配置文件"
                            : L"Select a Google Drive configuration file first";
        } else if (scope.mode == onedrive_mode && !valid_cli_arg_chars(scope.storage_config)) {
            out.detail = zh ? L"请先选择 OneDrive 配置文件"
                            : L"Select a OneDrive configuration file first";
        } else {
            out.detail = (report.state == L"unsupported")
                ? (zh ? L"此存储后端未提供容量配额接口。" : L"This backend does not report quota.")
                : (zh ? L"暂无法核实云端空间，可点击刷新重试。" : L"Could not verify cloud space. Refresh to retry.");
        }
        out.tooltip = build_slot_tooltip(out);
        return out;
    }

    // Error state — honest reason, never breaks local disk row.
    out.kind = SlotPresentationKind::Error;
    out.is_error = true;
    out.summary = zh ? L"无法加载云端空间" : L"Couldn't load cloud space";
    auto translated = translate_quota_code(report.detail, zh, false);
    if (translated.empty() && !report.error.empty()) {
        translated = translate_quota_code(report.error, zh, false);
    }
    if (!translated.empty()) {
        out.detail = std::move(translated);
    } else {
        std::wstring reason;
        if (!report.detail.empty()) reason = cap_copy(report.detail, 240);
        if (!report.error.empty()) {
            if (!reason.empty()) reason += L" \u00b7 ";
            reason += cap_copy(report.error, 240);
        }
        out.detail = reason.empty()
            ? (zh ? L"请检查网络连接后点击刷新重试。" : L"Check your connection and refresh to retry.")
            : std::move(reason);
    }
    out.tooltip = build_slot_tooltip(out);
    return out;
}

[[nodiscard]] inline SlotDisplayModel format_local_slot(
    bool has_workspace_root,
    SlotReport const& report,
    bool loading,
    bool zh) {
    SlotDisplayModel out{};
    out.title = std::wstring(local_slot_title(zh));

    if (loading) {
        out.kind = SlotPresentationKind::Loading;
        out.is_loading = true;
        out.summary = zh ? L"正在检查本地磁盘…" : L"Checking local disk…";
        out.tooltip = build_slot_tooltip(out);
        return out;
    }

    if (!has_workspace_root) {
        out.kind = SlotPresentationKind::Unavailable;
        out.is_muted = true;
        out.summary = zh ? L"未选择本地工作区目录" : L"No local workspace folder selected";
        out.detail = zh ? L"选择有效的本地工作区文件夹后即可查看磁盘占用。"
                        : L"Select a valid local workspace folder to view disk usage.";
        out.tooltip = build_slot_tooltip(out);
        return out;
    }

    out.source_line = format_source_label(
        report.backend.empty() ? std::wstring_view(L"local") : std::wstring_view(report.backend),
        report.source.empty() ? std::wstring_view(L"local-volume") : std::wstring_view(report.source),
        zh);

    if (report.state == L"ok") {
        if (should_show_progress_bar(SlotKind::Local, report.has_total, report.has_used, report.total, report.source)) {
            out.kind = SlotPresentationKind::QuotaBar;
            out.show_bar = true;
            const double reported_pct = report.has_percent
                ? report.percent
                : (100.0 * static_cast<double>(report.used) / static_cast<double>(report.total));
            out.bar_percent = std::clamp(reported_pct, 0.0, 100.0);
            out.percent_label = format_percent_1dp(reported_pct);
            out.is_warning = out.bar_percent >= 90.0;
            out.summary = format_size(report.used) + L" / " + format_size(report.total);

            std::wstring detail = report.has_free
                ? (zh ? (L"可用 " + format_size(report.free)) : (format_size(report.free) + L" free"))
                : (zh ? L"未报告可用空间" : L"Free space not reported");
            if (report.has_workspace) {
                std::wstring ws = (zh ? L"当前工作区 " : L"Workspace ") + format_size(report.workspace);
                out.inline_meta = ws;
            }
            out.detail = std::move(detail);
            out.tooltip = build_slot_tooltip(out);
            return out;
        }

        if (report.has_workspace) {
            out.kind = SlotPresentationKind::UsedOnly;
            out.show_bar = false;
            out.summary = (zh ? L"当前工作区 " : L"Workspace ") + format_size(report.workspace);
            out.inline_meta = out.summary;
            out.detail = zh ? L"未获取到磁盘卷总容量。" : L"Local volume total capacity was not reported.";
            out.tooltip = build_slot_tooltip(out);
            return out;
        }
    }

    if (report.state == L"unknown" || report.state == L"unsupported") {
        out.kind = SlotPresentationKind::Unavailable;
        out.is_muted = true;
        out.summary = zh ? L"本地磁盘用量暂不可用" : L"Local disk usage unavailable";
        auto translated = translate_quota_code(report.detail, zh, false);
        if (!translated.empty()) {
            out.detail = std::move(translated);
        } else {
            out.detail = !report.detail.empty()
                ? cap_copy(report.detail, 240)
                : (zh ? L"无法读取当前工作区所在本地卷容量。" : L"Could not read local volume capacity for this workspace.");
        }
        out.tooltip = build_slot_tooltip(out);
        return out;
    }

    out.kind = SlotPresentationKind::Error;
    out.is_error = true;
    out.summary = zh ? L"无法读取本地磁盘用量" : L"Couldn't read local disk usage";
    auto translated = translate_quota_code(report.detail, zh, false);
    if (translated.empty() && !report.error.empty()) {
        translated = translate_quota_code(report.error, zh, false);
    }
    out.detail = !translated.empty()
        ? std::move(translated)
        : (!report.error.empty()
               ? cap_copy(report.error, 240)
               : (!report.detail.empty()
                      ? cap_copy(report.detail, 240)
                      : (zh ? L"请确认本地工作区目录可访问后刷新重试。" : L"Verify the local workspace folder is accessible and refresh.")));
    out.tooltip = build_slot_tooltip(out);
    return out;
}

[[nodiscard]] inline std::wstring build_combined_tooltip(
    SlotDisplayModel const& remote_display,
    SlotDisplayModel const& local_display) {
    if (remote_display.tooltip.empty()) return local_display.tooltip;
    if (local_display.tooltip.empty()) return remote_display.tooltip;
    return remote_display.tooltip + L"\n\n" + local_display.tooltip;
}

// Compile-time invariants verified directly at header inclusion.
static_assert(classify_remote_query_kind(0, true, false, false) == RemoteQueryKind::ServerApi);
static_assert(classify_remote_query_kind(0, false, true, false) == RemoteQueryKind::None);
static_assert(classify_remote_query_kind(1, false, true, false) == RemoteQueryKind::StorageConfig);
static_assert(classify_remote_query_kind(2, false, false, true) == RemoteQueryKind::ResticRepo);
static_assert(classify_remote_query_kind(2, false, true, true) == RemoteQueryKind::StorageConfig);
static_assert(classify_remote_query_kind(3, false, true, false) == RemoteQueryKind::StorageConfig);
static_assert(remote_uses_token_env(RemoteQueryKind::ServerApi));
static_assert(!remote_uses_token_env(RemoteQueryKind::StorageConfig));
static_assert(remote_uses_restic_password_env(2, RemoteQueryKind::ResticRepo));
static_assert(remote_uses_restic_password_env(2, RemoteQueryKind::StorageConfig));
static_assert(!remote_uses_restic_password_env(1, RemoteQueryKind::StorageConfig));
static_assert(local_slot_independent_of_remote(true));
static_assert(!local_slot_independent_of_remote(false));
static_assert(!should_show_progress_bar(SlotKind::Remote, false, true, 0, L"workspace-usage"));
static_assert(!should_show_progress_bar(SlotKind::Remote, true, false, 100, L"sftp-volume"));
static_assert(should_show_progress_bar(SlotKind::Remote, true, true, 100, L"provider-quota"));
static_assert(should_show_progress_bar(SlotKind::Local, true, true, 100, L"local-volume"));
static_assert(is_over_quota_usage(SlotKind::Remote, true, true, 100, 150, L"provider-quota"));
static_assert(!is_over_quota_usage(SlotKind::Remote, true, true, 100, 100, L"provider-quota"));
static_assert(!is_over_quota_usage(SlotKind::Local, true, true, 100, 150, L"local-volume"));
static_assert(remote_backend_title(3, L"wps", true) == L"WPS 365");
static_assert(remote_backend_title(0, L"", true) == L"CloudSync 服务");
static_assert(remote_backend_title(1, L"webdav", true) == L"WebDAV");
static_assert(remote_backend_title(1, L"sftp", true) == L"SFTP");
static_assert(remote_backend_title(1, L"s3", true) == L"S3");
static_assert(remote_backend_title(2, L"restic", true) == L"Restic");
static_assert(local_slot_title(true) == L"本地磁盘");
static_assert(valid_http_server_url(L"https://sync.example.com"));
static_assert(!valid_http_server_url(L"https://sync.example.com --token bad"));
static_assert(!valid_http_server_url(L"ftp://sync.example.com"));
static_assert(mode_from_int(google_drive_mode) == Mode::GoogleDrive);
static_assert(mode_from_int(onedrive_mode) == Mode::OneDrive);
static_assert(classify_remote_query_kind(google_drive_mode, false, true, false) == RemoteQueryKind::StorageConfig);
static_assert(classify_remote_query_kind(google_drive_mode, true, false, true) == RemoteQueryKind::None);
static_assert(classify_remote_query_kind(onedrive_mode, false, true, false) == RemoteQueryKind::StorageConfig);
static_assert(classify_remote_query_kind(onedrive_mode, true, false, true) == RemoteQueryKind::None);
static_assert(!remote_uses_restic_password_env(google_drive_mode, RemoteQueryKind::StorageConfig));
static_assert(!remote_uses_restic_password_env(onedrive_mode, RemoteQueryKind::StorageConfig));
static_assert(normalize_backend_for_mode(google_drive_mode, L"") == L"google-drive");
static_assert(normalize_backend_for_mode(onedrive_mode, L"") == L"onedrive");
static_assert(remote_backend_title(google_drive_mode, L"", true) == L"Google Drive");
static_assert(remote_backend_title(google_drive_mode, L"", false) == L"Google Drive");
static_assert(remote_backend_title(onedrive_mode, L"", true) == L"OneDrive");
static_assert(remote_backend_title(onedrive_mode, L"", false) == L"OneDrive");
static_assert(local_slot_subtitle(true) == L"本地磁盘");
static_assert(local_slot_subtitle(false) == L"Local disk");

} // namespace dual_capacity

#endif // CLOUDSYNC_DUAL_CAPACITY_ROUTE_H
