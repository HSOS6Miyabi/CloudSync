#pragma once

#include <algorithm>
#include <cwctype>
#include <filesystem>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace od_gd_workspace_contract {

constexpr int server_mode = 0;
constexpr int direct_mode = 1;
constexpr int restic_mode = 2;
constexpr int wps_mode = 3;
// Registry value 4 remains reserved/unsupported.
constexpr int google_drive_mode = 5;
constexpr int onedrive_mode = 6;
constexpr int google_drive_combo_index = 4;
constexpr int onedrive_combo_index = 5;

constexpr unsigned min_interval_seconds = 1;
constexpr unsigned default_interval_seconds = 60;
constexpr unsigned max_interval_seconds = 3600;

constexpr bool is_google_drive_mode(int mode) noexcept {
    return mode == google_drive_mode;
}

constexpr bool is_onedrive_mode(int mode) noexcept {
    return mode == onedrive_mode;
}

constexpr bool is_drive_mode(int mode) noexcept {
    return is_google_drive_mode(mode) || is_onedrive_mode(mode);
}

constexpr int settings_combo_index(int mode) noexcept {
    if (mode == onedrive_mode) return onedrive_combo_index;
    return mode == google_drive_mode ? google_drive_combo_index : mode;
}

constexpr int mode_for_combo(int index) noexcept {
    if (index == onedrive_combo_index) return onedrive_mode;
    return index == google_drive_combo_index ? google_drive_mode : index;
}

constexpr std::wstring_view expected_backend_name(int mode) noexcept {
    if (mode == onedrive_mode) return L"onedrive";
    if (mode == google_drive_mode) return L"google-drive";
    if (mode == wps_mode) return L"wps";
    return L"";
}

constexpr bool matches_expected_backend(int mode, std::wstring_view backend) noexcept {
    const auto expected = expected_backend_name(mode);
    return !expected.empty() && backend == expected;
}

constexpr std::wstring_view online_portal_url(int mode) noexcept {
    if (mode == onedrive_mode) return L"https://www.microsoft365.com/launch/onedrive/";
    if (mode == google_drive_mode) return L"https://drive.google.com/";
    return L"";
}

constexpr std::wstring_view workspace_mode_display_name(int mode, bool chinese) noexcept {
    switch (mode) {
        case server_mode:
            return chinese ? L"CloudSync 服务器" : L"CloudSync server";
        case direct_mode:
            return chinese ? L"标准存储（单向）" : L"Standard storage (one-way)";
        case restic_mode:
            return chinese ? L"Restic 存储库" : L"Restic repository";
        case wps_mode:
            return L"WPS 365";
        case google_drive_mode:
            return L"Google Drive";
        case onedrive_mode:
            return chinese ? L"Microsoft OneDrive（个人版和企业版）"
                           : L"Microsoft OneDrive (Personal and Business)";
        default:
            return chinese ? L"未配置" : L"Not configured";
    }
}

inline std::wstring trim_copy(std::wstring_view raw) {
    size_t first = 0;
    while (first < raw.size() && std::iswspace(raw[first])) ++first;
    size_t last = raw.size();
    while (last > first && std::iswspace(raw[last - 1])) --last;
    return std::wstring(raw.substr(first, last - first));
}

inline bool has_control_chars(std::wstring_view value) noexcept {
    for (wchar_t ch : value) {
        if (ch < 0x20 || ch == 0x7f) return true;
    }
    return false;
}

inline std::wstring lower_ascii_or_wide(std::wstring value) {
    for (wchar_t& ch : value) {
        if (ch >= L'A' && ch <= L'Z') {
            ch = static_cast<wchar_t>(ch - L'A' + L'a');
        } else {
            ch = static_cast<wchar_t>(std::towlower(ch));
        }
    }
    return value;
}

inline std::wstring strip_extended_prefix(std::wstring value) {
    if (value.starts_with(L"\\\\?\\UNC\\") || value.starts_with(L"\\\\?\\unc\\")) {
        return L"\\\\" + value.substr(8);
    }
    if (value.starts_with(L"\\\\?\\")) {
        return value.substr(4);
    }
    return value;
}

inline std::wstring normalized_path_key(std::wstring_view raw) {
    std::wstring trimmed = trim_copy(raw);
    if (trimmed.empty()) return {};
    for (wchar_t& ch : trimmed) {
        if (ch == L'/') ch = L'\\';
    }
    trimmed = strip_extended_prefix(std::move(trimmed));
    std::wstring normalized = std::filesystem::path(trimmed).lexically_normal().wstring();
    for (wchar_t& ch : normalized) {
        if (ch == L'/') ch = L'\\';
    }
    while (normalized.size() > 3 && normalized.back() == L'\\') {
        normalized.pop_back();
    }
    return lower_ascii_or_wide(std::move(normalized));
}

inline bool is_valid_absolute_path(std::wstring_view raw) {
    if (has_control_chars(raw)) return false;
    std::wstring trimmed = trim_copy(raw);
    if (trimmed.empty()) return false;
    return std::filesystem::path(trimmed).is_absolute();
}

// Case-insensitive path containment (child == parent or child is inside parent).
inline bool path_within(std::wstring_view child, std::wstring_view parent) {
    const std::wstring c = normalized_path_key(child);
    const std::wstring p = normalized_path_key(parent);
    if (p.empty() || c.size() < p.size()) return false;
    if (c.compare(0, p.size(), p) != 0) return false;
    if (c.size() == p.size()) return true;
    if (p.back() == L'\\') return true;
    return c[p.size()] == L'\\';
}

inline bool paths_overlap(std::wstring_view a, std::wstring_view b) {
    return path_within(a, b) || path_within(b, a);
}

inline bool is_valid_profile_segment(std::wstring_view profile_id) {
    if (has_control_chars(profile_id)) return false;
    const std::wstring trimmed = trim_copy(profile_id);
    if (trimmed.empty() || trimmed == L"." || trimmed == L"..") {
        return false;
    }
    for (wchar_t ch : trimmed) {
        if (ch == L'\\' || ch == L'/' || ch == L':' || ch == L'*' || ch == L'?' ||
            ch == L'"' || ch == L'<' || ch == L'>' || ch == L'|') {
            return false;
        }
    }
    return true;
}

// Recommended external index path for OneDrive:
// %LOCALAPPDATA%\CloudSync\OneDrive\<profile>
inline std::wstring recommended_onedrive_index_path(
    std::wstring_view local_app_data,
    std::wstring_view profile_id) {
    const std::wstring base = trim_copy(local_app_data);
    const std::wstring profile = trim_copy(profile_id);
    if (!is_valid_absolute_path(base) || !is_valid_profile_segment(profile)) {
        return {};
    }
    std::filesystem::path out = std::filesystem::path(base) / L"CloudSync" / L"OneDrive" / profile;
    std::wstring result = out.lexically_normal().wstring();
    for (wchar_t& ch : result) {
        if (ch == L'/') ch = L'\\';
    }
    return result;
}

inline bool is_recommended_onedrive_index_selected(
    std::wstring_view state_path,
    std::wstring_view local_app_data,
    std::wstring_view profile_id) {
    const std::wstring recommended = recommended_onedrive_index_path(local_app_data, profile_id);
    if (recommended.empty()) return false;
    const std::wstring trimmed_state = trim_copy(state_path);
    if (trimmed_state.empty()) return true;
    return normalized_path_key(trimmed_state) == normalized_path_key(recommended);
}

enum class PathValidationError {
    None,
    UnsupportedMode,
    InvalidRoot,
    InvalidState,
    InvalidConfig,
    ConfigOverlapsRoot,
    StateOverlapsRoot,
    ConfigOverlapsState
};

inline PathValidationError validate_workspace_paths(
    int mode,
    std::wstring_view root_path,
    std::wstring_view state_path,
    std::wstring_view config_path) {
    if (!is_drive_mode(mode)) return PathValidationError::UnsupportedMode;
    if (!is_valid_absolute_path(root_path)) return PathValidationError::InvalidRoot;
    if (!is_valid_absolute_path(config_path)) return PathValidationError::InvalidConfig;
    if (!is_valid_absolute_path(state_path)) return PathValidationError::InvalidState;

    if (paths_overlap(config_path, root_path)) {
        return PathValidationError::ConfigOverlapsRoot;
    }
    if (is_onedrive_mode(mode)) {
        if (paths_overlap(state_path, root_path)) {
            return PathValidationError::StateOverlapsRoot;
        }
        if (paths_overlap(config_path, state_path)) {
            return PathValidationError::ConfigOverlapsState;
        }
    }
    return PathValidationError::None;
}

constexpr std::wstring_view path_validation_message(
    PathValidationError err,
    int mode,
    bool chinese) noexcept {
    switch (err) {
        case PathValidationError::None:
            return L"";
        case PathValidationError::UnsupportedMode:
            return chinese ? L"不支持的云盘同步模式。" : L"Unsupported drive synchronization mode.";
        case PathValidationError::InvalidRoot:
            return chinese ? L"请选择有效的本地同步绝对路径。" : L"Choose a valid absolute local sync folder.";
        case PathValidationError::InvalidState:
            return is_onedrive_mode(mode)
                ? (chinese ? L"请为 OneDrive 选择有效的外部索引目录。"
                           : L"Choose a valid external index directory for OneDrive.")
                : (chinese ? L"请选择有效的索引目录绝对路径。"
                           : L"Choose a valid absolute index directory.");
        case PathValidationError::InvalidConfig:
            return chinese ? L"请选择有效的 JSON 配置文件绝对路径。"
                           : L"Choose a valid absolute JSON configuration file path.";
        case PathValidationError::ConfigOverlapsRoot:
            return is_onedrive_mode(mode)
                ? (chinese ? L"请将 OneDrive 配置文件放在同步目录和索引目录之外。"
                           : L"Keep the OneDrive configuration outside both the sync folder and index directory.")
                : (chinese ? L"请将 Google Drive 配置文件放在同步目录之外。"
                           : L"Keep the Google Drive configuration outside the sync folder.");
        case PathValidationError::StateOverlapsRoot:
            return chinese ? L"请为 OneDrive 选择同步目录之外的独立外部索引目录。"
                           : L"Choose a separate external index directory outside the sync folder for OneDrive.";
        case PathValidationError::ConfigOverlapsState:
            return chinese ? L"请将 OneDrive 配置文件放在同步目录和索引目录之外。"
                           : L"Keep the OneDrive configuration outside both the sync folder and index directory.";
    }
    return L"";
}

inline std::wstring quote_arg(std::wstring_view value) {
    std::wstring out = L"\"";
    size_t slashes = 0;
    for (wchar_t ch : value) {
        if (ch == L'\\') {
            ++slashes;
            continue;
        }
        if (ch == L'"') {
            out.append(slashes * 2 + 1, L'\\');
            out.push_back(ch);
        } else {
            out.append(slashes, L'\\');
            out.push_back(ch);
        }
        slashes = 0;
    }
    out.append(slashes * 2, L'\\');
    out.push_back(L'"');
    return out;
}

inline bool is_valid_interval(unsigned interval_seconds) noexcept {
    return interval_seconds >= min_interval_seconds && interval_seconds <= max_interval_seconds;
}

// Desktop sync CLI assembly:
// - OneDrive: `onedrive --root <r> --state <s> --storage <c> --interval <n>`
//   Never passes --delete-local, --delete-remote, --sign-in, or --initialize.
// - Google Drive: `google-drive --root <r> --state <s> --storage <c> --interval <n>`
//   Never passes --delete-local or --delete-remote.
inline std::optional<std::vector<std::wstring>> build_sync_args(
    int mode,
    std::wstring_view root_path,
    std::wstring_view state_path,
    std::wstring_view config_path,
    unsigned interval_seconds = default_interval_seconds,
    std::wstring_view desktop_profile = L"") {
    if (!is_valid_interval(interval_seconds)) return std::nullopt;
    if (validate_workspace_paths(mode, root_path, state_path, config_path) != PathValidationError::None) {
        return std::nullopt;
    }
    const std::wstring profile = trim_copy(desktop_profile);
    if (!profile.empty() && !is_valid_profile_segment(profile)) {
        return std::nullopt;
    }

    std::vector<std::wstring> args;
    if (!profile.empty()) {
        args.emplace_back(L"--desktop-profile");
        args.emplace_back(profile);
    }
    args.emplace_back(is_onedrive_mode(mode) ? L"onedrive" : L"google-drive");
    args.emplace_back(L"--root");
    args.emplace_back(trim_copy(root_path));
    args.emplace_back(L"--state");
    args.emplace_back(trim_copy(state_path));
    args.emplace_back(L"--storage");
    args.emplace_back(trim_copy(config_path));
    args.emplace_back(L"--interval");
    args.emplace_back(std::to_wstring(interval_seconds));
    return args;
}

inline std::wstring format_command_line(std::vector<std::wstring> const& args) {
    std::wstring cmd;
    for (size_t i = 0; i < args.size(); ++i) {
        if (i > 0) cmd.push_back(L' ');
        const auto& arg = args[i];
        bool needs_quote = arg.empty();
        for (wchar_t ch : arg) {
            if (ch == L' ' || ch == L'\t' || ch == L'"' || ch == L'\\' || ch == L':') {
                needs_quote = true;
                break;
            }
        }
        if (needs_quote) {
            cmd += quote_arg(arg);
        } else {
            cmd += arg;
        }
    }
    return cmd;
}

inline std::optional<std::wstring> build_sync_command_line(
    int mode,
    std::wstring_view root_path,
    std::wstring_view state_path,
    std::wstring_view config_path,
    unsigned interval_seconds = default_interval_seconds,
    std::wstring_view desktop_profile = L"") {
    auto args = build_sync_args(mode, root_path, state_path, config_path, interval_seconds, desktop_profile);
    if (!args) return std::nullopt;
    return format_command_line(*args);
}

// Strictly read-only storage-test CLI assembly:
// `storage-test --storage <q> --saved-card-mode onedrive|google-drive`
// Never passes --write.
inline std::optional<std::vector<std::wstring>> build_storage_test_args(
    int mode,
    std::wstring_view config_path) {
    if (!is_drive_mode(mode) || !is_valid_absolute_path(config_path)) {
        return std::nullopt;
    }
    return std::vector<std::wstring>{
        L"storage-test",
        L"--storage",
        trim_copy(config_path),
        L"--saved-card-mode",
        std::wstring(expected_backend_name(mode))
    };
}

inline std::optional<std::wstring> build_storage_test_command_line(
    int mode,
    std::wstring_view config_path) {
    auto args = build_storage_test_args(mode, config_path);
    if (!args) return std::nullopt;
    return format_command_line(*args);
}

inline bool has_forbidden_desktop_sync_flag(
    std::vector<std::wstring> const& args,
    int mode) noexcept {
    for (const auto& arg : args) {
        if (arg == L"--delete-local" || arg == L"--delete-remote" || arg == L"--write") {
            return true;
        }
        if (is_onedrive_mode(mode) && (arg == L"--sign-in" || arg == L"--initialize")) {
            return true;
        }
    }
    return false;
}

inline bool is_readonly_storage_test_args(
    std::vector<std::wstring> const& args,
    int mode) noexcept {
    if (!is_drive_mode(mode) || args.size() != 5) return false;
    if (args[0] != L"storage-test" || args[1] != L"--storage" || args[2].empty() ||
        args[3] != L"--saved-card-mode" || args[4] != expected_backend_name(mode)) {
        return false;
    }
    for (const auto& arg : args) {
        if (arg == L"--write") return false;
    }
    return true;
}

// Friendly storage summary formatter for OneDrive (`root` vs Entire drive)
// and Google Drive (`root_id` / Shared Drive `drive_id`).
inline std::optional<std::wstring> friendly_storage_summary(
    std::wstring_view backend,
    std::map<std::wstring, std::wstring> const& options,
    bool chinese) {
    auto lookup_trimmed = [&](std::wstring const& key) -> std::wstring {
        auto it = options.find(key);
        if (it == options.end()) return {};
        return trim_copy(it->second);
    };

    if (backend == L"onedrive") {
        std::wstring summary = L"Microsoft OneDrive";
        const std::wstring root = lookup_trimmed(L"root");
        if (!root.empty()) {
            summary += L" · ";
            summary += root;
        } else {
            summary += chinese ? L" · 整个云盘" : L" · Entire drive";
        }
        return summary;
    }

    if (backend == L"google-drive") {
        std::wstring summary = L"Google Drive";
        const std::wstring drive_id = lookup_trimmed(L"drive_id");
        const std::wstring root_id = lookup_trimmed(L"root_id");
        if (!drive_id.empty()) {
            summary += chinese ? L" · 共享云端硬盘 " : L" · Shared Drive ";
            summary += drive_id;
        }
        if (!root_id.empty()) {
            summary += chinese ? L" · 文件夹 " : L" · Folder ";
            summary += root_id;
        }
        return summary;
    }

    return std::nullopt;
}

}  // namespace od_gd_workspace_contract
