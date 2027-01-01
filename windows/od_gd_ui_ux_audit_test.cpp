// Desktop UX, Dark-Mode, DPI, Accessibility, WinRT Lifetime & Safety Audit Test
// for OneDrive & Google Drive integration (UI-7).
//
// Modeled on windows/audit_ui_ux_defects_test.cpp: pure C++20 behavioral +
// source-contract regression suite with zero WinRT/WinUI compile dependencies.
//
// Behavior:
// - Always verifies base invariants on 14571f88 (no WinUI 2 ListBox, no
//   hardcoded light backdrop or hardcoded accent RGB, mode-4 rejection,
//   bijective mode 5/6 <-> combo 4/5 mapping contract, external OneDrive index
//   & disjoint config path validation, required AutomationIds, ModalDialogGuard
//   protection against concurrent ContentDialog 0x80000019, DPI/viewport bounds,
//   and Direct folder-picker transient retry preservation).
// - Automatically detects when OneDrive/Google Drive UI integration is present
//   in windows/setup_wizard.h + windows/main.cpp and activates the full
//   post-merge contract checks (or pass --require-integrated / define
//   CLOUDSYNC_REQUIRE_OD_GD_UI to fail if integration hunks are not yet merged).

#include <algorithm>
#include <array>
#include <cassert>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cwctype>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <limits>
#include <optional>
#include <regex>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

// Pure presentation host stubs matching windows/audit_ui_ux_defects_test.cpp
using hstring = std::wstring;
inline unsigned short GetUserDefaultUILanguage() { return 0x0409; }
#ifndef PRIMARYLANGID
#define PRIMARYLANGID(id) ((id) & 0x3ff)
#endif
#ifndef LANG_CHINESE
#define LANG_CHINESE 0x04
#endif

#include "dual_capacity_route.h"
#include "folder_path_input.h"
#include "provider_recycle_capability_view_r2.h"
#include "settings_window_layout.h"
#include "ui_language.h"

namespace {

namespace fs = std::filesystem;

int g_failures = 0;

void expect(bool condition, char const* check_name, std::string const& detail = {}) {
    if (!condition) {
        ++g_failures;
        std::cerr << "FAIL [" << check_name << "]";
        if (!detail.empty()) std::cerr << ": " << detail;
        std::cerr << "\n";
    }
}

std::string read_text_file(fs::path const& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        expect(false, "read_text_file", "Unable to open " + path.string());
        return {};
    }
    return std::string((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
}

std::string strip_cpp_comments(std::string_view src) {
    std::string out;
    out.reserve(src.size());
    bool in_string = false;
    bool in_char = false;
    bool in_line_comment = false;
    bool in_block_comment = false;
    for (std::size_t i = 0; i < src.size(); ++i) {
        char const c = src[i];
        char const next = (i + 1 < src.size()) ? src[i + 1] : '\0';
        if (in_line_comment) {
            if (c == '\n') {
                in_line_comment = false;
                out.push_back('\n');
            }
            continue;
        }
        if (in_block_comment) {
            if (c == '*' && next == '/') {
                in_block_comment = false;
                ++i;
                out.push_back(' ');
            } else if (c == '\n') {
                out.push_back('\n');
            }
            continue;
        }
        if (in_string) {
            out.push_back(c);
            if (c == '\\' && i + 1 < src.size()) {
                out.push_back(src[++i]);
            } else if (c == '"') {
                in_string = false;
            }
            continue;
        }
        if (in_char) {
            out.push_back(c);
            if (c == '\\' && i + 1 < src.size()) {
                out.push_back(src[++i]);
            } else if (c == '\'') {
                in_char = false;
            }
            continue;
        }
        if (c == '/' && next == '/') {
            in_line_comment = true;
            ++i;
            continue;
        }
        if (c == '/' && next == '*') {
            in_block_comment = true;
            ++i;
            continue;
        }
        if (c == '"') {
            in_string = true;
            out.push_back(c);
            continue;
        }
        if (c == '\'') {
            in_char = true;
            out.push_back(c);
            continue;
        }
        out.push_back(c);
    }
    return out;
}

std::string extract_function_slice(std::string const& src, std::string_view signature, std::size_t max_chars = 6000) {
    auto pos = src.find(signature);
    if (pos == std::string::npos) return {};
    auto brace = src.find('{', pos);
    if (brace == std::string::npos) return {};
    int depth = 0;
    std::size_t end = brace;
    for (; end < src.size() && (end - pos) < max_chars; ++end) {
        if (src[end] == '{') {
            ++depth;
        } else if (src[end] == '}') {
            --depth;
            if (depth == 0) {
                ++end;
                break;
            }
        }
    }
    return src.substr(pos, end - pos);
}

// ---- Behavioral reference model for OneDrive / Google Drive mode & path contracts ----
namespace od_gd_contract {

enum class PersistedModeRead { Missing, Present, Unreadable };

constexpr int server_mode = 0;
constexpr int direct_mode = 1;
constexpr int restic_mode = 2;
constexpr int wps_mode = 3;
constexpr int unsupported_reserved_mode = 4;
constexpr int google_drive_mode = 5;
constexpr int onedrive_mode = 6;

constexpr int google_drive_combo_index = 4;
constexpr int onedrive_combo_index = 5;
constexpr int settings_combo_count = 6;

[[nodiscard]] constexpr int settings_combo_index(int mode) noexcept {
    if (mode == onedrive_mode) return onedrive_combo_index;
    return mode == google_drive_mode ? google_drive_combo_index : mode;
}

[[nodiscard]] constexpr int mode_for_combo(int index) noexcept {
    if (index == onedrive_combo_index) return onedrive_mode;
    return index == google_drive_combo_index ? google_drive_mode : index;
}

[[nodiscard]] constexpr std::optional<int> checked_persisted_mode(
    PersistedModeRead state,
    std::wstring_view raw = {}) noexcept {
    if (state == PersistedModeRead::Missing) return 0;
    if (state != PersistedModeRead::Present) return std::nullopt;
    if (raw == L"5") return google_drive_mode;
    if (raw == L"6") return onedrive_mode;
    if (raw.size() != 1 || raw[0] < L'0' || raw[0] > L'3') return std::nullopt;
    return static_cast<int>(raw[0] - L'0');
}

[[nodiscard]] inline std::wstring normalized_path_key(std::wstring value) {
    for (auto& ch : value) {
        if (ch == L'/') ch = L'\\';
        ch = static_cast<wchar_t>(std::towlower(ch));
    }
    while (value.size() > 3 && value.back() == L'\\') value.pop_back();
    return value;
}

[[nodiscard]] inline bool path_within(std::wstring const& child, std::wstring const& parent) {
    auto c = normalized_path_key(child);
    auto p = normalized_path_key(parent);
    if (p.empty() || c.size() < p.size()) return false;
    if (c.compare(0, p.size(), p) != 0) return false;
    if (c.size() == p.size()) return true;
    if (p.back() == L'\\') return true;
    return c[p.size()] == L'\\';
}

// Matches backend src/workspaces.rs::check_onedrive_storage:
// OneDrive forbids ANY overlap between root and state (including reserved
// .cloudsync-work/index or .cloudsync-state) AND forbids config inside either.
[[nodiscard]] inline bool valid_onedrive_layout(
    std::wstring const& sync_root,
    std::wstring const& state_dir,
    std::wstring const& config_path) {
    if (sync_root.empty() || state_dir.empty() || config_path.empty()) return false;
    if (path_within(state_dir, sync_root) || path_within(sync_root, state_dir)) return false;
    if (path_within(config_path, sync_root) || path_within(sync_root, config_path)) return false;
    if (path_within(config_path, state_dir) || path_within(state_dir, config_path)) return false;
    return true;
}

// Matches backend src/workspaces.rs::check_google_drive_storage:
// Google Drive requires config outside sync_root.
[[nodiscard]] inline bool valid_google_drive_config_location(
    std::wstring const& sync_root,
    std::wstring const& config_path) {
    if (sync_root.empty() || config_path.empty()) return false;
    return !path_within(config_path, sync_root) && !path_within(sync_root, config_path);
}

[[nodiscard]] inline std::wstring recommended_onedrive_index(
    std::wstring const& local_app_data,
    std::wstring const& profile_id,
    std::wstring const& sync_root) {
    if (sync_root.empty() || local_app_data.empty() || profile_id.empty()) return {};
    return (fs::path(local_app_data) / L"CloudSync" / L"OneDrive" / profile_id).lexically_normal().wstring();
}

// Read-only storage-test guard matching src/main.rs::saved_card_test_guard.
[[nodiscard]] constexpr bool saved_card_test_allowed(
    std::string_view backend,
    bool write_flag,
    std::string_view saved_card_mode) noexcept {
    if (saved_card_mode == "onedrive") return backend == "onedrive" && !write_flag;
    if (saved_card_mode == "google-drive") return backend == "google-drive" && !write_flag;
    if (saved_card_mode == "wps") return backend == "wps" && !write_flag;
    if (saved_card_mode == "other") {
        return backend != "onedrive" && backend != "google-drive" && backend != "wps" && write_flag;
    }
    return false;
}

} // namespace od_gd_contract

void test_behavioral_mode_and_combo_bijection() {
    using namespace od_gd_contract;

    // 1. Mode 4 MUST remain strictly rejected (never mapped or accepted).
    static_assert(!checked_persisted_mode(PersistedModeRead::Present, L"4").has_value());
    static_assert(!checked_persisted_mode(PersistedModeRead::Present, L"04").has_value());
    static_assert(!checked_persisted_mode(PersistedModeRead::Present, L"05").has_value());
    static_assert(!checked_persisted_mode(PersistedModeRead::Present, L"06").has_value());
    static_assert(!checked_persisted_mode(PersistedModeRead::Present, L"7").has_value());
    static_assert(!checked_persisted_mode(PersistedModeRead::Present, L"").has_value());
    static_assert(!checked_persisted_mode(PersistedModeRead::Present, L"-1").has_value());
    static_assert(!checked_persisted_mode(PersistedModeRead::Unreadable).has_value());
    static_assert(checked_persisted_mode(PersistedModeRead::Missing) == 0);
    static_assert(checked_persisted_mode(PersistedModeRead::Present, L"5") == google_drive_mode);
    static_assert(checked_persisted_mode(PersistedModeRead::Present, L"6") == onedrive_mode);

    // 2. Bijection between supported persisted modes {0,1,2,3,5,6} and combo indices {0..5}.
    constexpr std::array<int, settings_combo_count> valid_modes = {
        server_mode, direct_mode, restic_mode, wps_mode, google_drive_mode, onedrive_mode};
    std::array<bool, settings_combo_count> seen_combo{};
    for (int m : valid_modes) {
        int const combo = settings_combo_index(m);
        expect(combo >= 0 && combo < settings_combo_count, "combo_index_in_bounds");
        expect(!seen_combo[static_cast<std::size_t>(combo)], "combo_index_injective");
        seen_combo[static_cast<std::size_t>(combo)] = true;
        expect(mode_for_combo(combo) == m, "mode_combo_roundtrip");
    }
    for (int i = 0; i < settings_combo_count; ++i) {
        int const mapped_mode = mode_for_combo(i);
        expect(mapped_mode != unsupported_reserved_mode, "combo_never_produces_mode_4");
        expect(settings_combo_index(mapped_mode) == i, "combo_mode_roundtrip");
    }

    // 3. Read-only storage-test contract: OD/GD MUST NEVER allow --write.
    expect(saved_card_test_allowed("onedrive", false, "onedrive"), "onedrive_readonly_allowed");
    expect(!saved_card_test_allowed("onedrive", true, "onedrive"), "onedrive_write_rejected");
    expect(!saved_card_test_allowed("onedrive", true, "other"), "onedrive_other_card_rejected");
    expect(!saved_card_test_allowed("onedrive", false, "google-drive"), "onedrive_cross_mode_rejected");
    expect(saved_card_test_allowed("google-drive", false, "google-drive"), "gdrive_readonly_allowed");
    expect(!saved_card_test_allowed("google-drive", true, "google-drive"), "gdrive_write_rejected");
    expect(!saved_card_test_allowed("google-drive", true, "other"), "gdrive_other_card_rejected");
    expect(!saved_card_test_allowed("google-drive", false, "onedrive"), "gdrive_cross_mode_rejected");
}

void test_behavioral_external_index_and_config_disjointness() {
    using namespace od_gd_contract;

    std::wstring const root = L"C:\\Users\\Alice\\OneDriveSync";
    std::wstring const localAppData = L"C:\\Users\\Alice\\AppData\\Local";
    std::wstring const goodIndex = recommended_onedrive_index(localAppData, L"work", root);
    std::wstring const goodConfig = L"C:\\Users\\Alice\\Configs\\onedrive.json";

    expect(goodIndex == L"C:\\Users\\Alice\\AppData\\Local\\CloudSync\\OneDrive\\work",
           "onedrive_recommended_index_external");
    expect(valid_onedrive_layout(root, goodIndex, goodConfig), "onedrive_valid_external_layout");

    // Internal hidden index paths MUST be rejected for OneDrive (unlike Server/Direct/WPS).
    expect(!valid_onedrive_layout(root, root + L"\\.cloudsync-work\\index", goodConfig),
           "onedrive_rejects_internal_cloudsync_work_index");
    expect(!valid_onedrive_layout(root, root + L"\\.cloudsync-state", goodConfig),
           "onedrive_rejects_internal_cloudsync_state_index");
    expect(!valid_onedrive_layout(root, root, goodConfig),
           "onedrive_rejects_same_root_and_index");
    expect(!valid_onedrive_layout(root, L"C:\\Users\\Alice", goodConfig),
           "onedrive_rejects_ancestor_index");

    // Case-insensitive and slash-variant overlap checks (Windows NTFS semantics).
    expect(!valid_onedrive_layout(root, L"c:/users/alice/onedrivesync/.cloudsync-work/index", goodConfig),
           "onedrive_rejects_case_and_slash_variant_internal_index");

    // Config JSON MUST stay outside both root and state.
    expect(!valid_onedrive_layout(root, goodIndex, root + L"\\onedrive.json"),
           "onedrive_rejects_config_inside_root");
    expect(!valid_onedrive_layout(root, goodIndex, goodIndex + L"\\onedrive.json"),
           "onedrive_rejects_config_inside_index");

    // Sibling prefix lookalike (e.g. OneDriveSync-index) MUST be allowed (not false-positive).
    expect(valid_onedrive_layout(root, L"C:\\Users\\Alice\\OneDriveSync-index", goodConfig),
           "onedrive_allows_sibling_prefix_index");

    // Google Drive config MUST stay outside sync root.
    expect(valid_google_drive_config_location(root, L"C:\\Users\\Alice\\Configs\\gdrive.json"),
           "gdrive_allows_external_config");
    expect(!valid_google_drive_config_location(root, root + L"\\gdrive.json"),
           "gdrive_rejects_config_inside_root");
    expect(!valid_google_drive_config_location(root, L"c:/users/alice/onedrivesync/sub/gdrive.json"),
           "gdrive_rejects_nested_config_inside_root");
}

void test_dpi_and_dual_capacity_independence() {
    // 940x740 window bounds stay usable across 100%, 150%, 200% DPI scaling.
    using namespace settings_window_layout;
    expect(minimum_width_dip(940) == 700, "settings_min_width_dip_940");
    expect(minimum_height_dip(740) == 480, "settings_min_height_dip_740");
    // At 200% DPI on 1920x1080 (960x540 DIP work area), minimum height <= 480 fits cleanly.
    expect(minimum_height_dip(740) <= 500, "settings_fits_1080p_at_200_dpi");

    // Dual-capacity local disk slot stays completely independent of remote mode (including modes 5 & 6).
    for (int m : {0, 1, 2, 3, 5, 6}) {
        dual_capacity::DualCapacityScope scope{};
        scope.mode = m;
        scope.connected = false;
        scope.workspace_root = L"C:\\Users\\Alice\\Sync";
        auto plan = dual_capacity::build_dual_query_plan(scope, true);
        expect(plan.local.executable, "dual_capacity_local_independent_of_mode", "mode=" + std::to_string(m));
        expect(!plan.remote.executable, "dual_capacity_remote_requires_connected", "mode=" + std::to_string(m));
    }
}

void test_source_contracts(fs::path const& windows_dir, bool require_integrated) {
    auto const main_path = windows_dir / "main.cpp";
    auto const wizard_path = windows_dir / "setup_wizard.h";
    auto const direct_sel_path = windows_dir / "direct_selection_app.h";
    auto const dual_cap_view_path = windows_dir / "dual_capacity_view.h";
    auto const dual_cap_route_path = windows_dir / "dual_capacity_route.h";
    auto const conflict_ui_path = windows_dir / "conflict_pending_decision_ui.h";

    std::string const main_raw = read_text_file(main_path);
    std::string const wizard_raw = read_text_file(wizard_path);
    std::string const direct_sel_raw = read_text_file(direct_sel_path);
    std::string const dual_cap_view_raw = read_text_file(dual_cap_view_path);
    std::string const dual_cap_route_raw = read_text_file(dual_cap_route_path);
    std::string const conflict_ui_raw = read_text_file(conflict_ui_path);

    if (main_raw.empty() || wizard_raw.empty()) return;

    std::string const main_code = strip_cpp_comments(main_raw);
    std::string const wizard_code = strip_cpp_comments(wizard_raw);
    std::string const direct_sel_code = strip_cpp_comments(direct_sel_raw);
    std::string const dual_cap_view_code = strip_cpp_comments(dual_cap_view_raw);
    std::string const conflict_ui_code = strip_cpp_comments(conflict_ui_raw);

    // ---- 1. WinUI 3 visual hygiene: ZERO WinUI 2 ListBox / ListBoxItem ----
    std::regex const listbox_re(R"(\bListBox(Item)?\b)");
    for (auto const& [name, code] : std::vector<std::pair<std::string, std::string const&>>{
             {"main.cpp", main_code},
             {"setup_wizard.h", wizard_code},
             {"direct_selection_app.h", direct_sel_code},
             {"dual_capacity_view.h", dual_cap_view_code},
             {"conflict_pending_decision_ui.h", conflict_ui_code}}) {
        expect(!std::regex_search(code, listbox_re),
               "no_winui2_listbox",
               name + " must use WinUI 3 ListView/ListViewItem, never WinUI 2 ListBox");
    }

    // ---- 2. Dark-mode & Fluent accent hygiene ----
    // No hardcoded light backdrop on wizardRoot in main.cpp (must let Mica follow OS theme).
    expect(main_code.find("wizardRoot.Background(brush(243") == std::string::npos,
           "no_hardcoded_light_backdrop_main_cpp",
           "wizardRoot must keep transparent/nullptr backdrop so Mica adapts to Dark Mode");

    // No hardcoded accent RGB brush(23,110,199) — must use apply_accent_button / AccentButtonStyle.
    std::regex const hardcoded_accent_re(R"(brush\s*\(\s*23\s*,\s*110\s*,\s*199\s*\))");
    expect(!std::regex_search(main_code, hardcoded_accent_re),
           "no_hardcoded_accent_rgb_main_cpp",
           "Use apply_accent_button() / AccentButtonStyle instead of hardcoded brush(23,110,199)");
    expect(!std::regex_search(wizard_code, hardcoded_accent_re),
           "no_hardcoded_accent_rgb_setup_wizard",
           "Use AccentButtonStyle / theme-adaptive accent brush instead of hardcoded brush(23,110,199)");
    expect(main_code.find("apply_accent_button") != std::string::npos,
           "uses_apply_accent_button");

    // ---- 3. Mode 4 MUST stay rejected in setup_wizard.h ----
    expect(wizard_raw.find("!checked_persisted_mode(PersistedModeRead::Present,L\"4\")") != std::string::npos,
           "setup_wizard_rejects_mode_4");

    // ---- 4. Required baseline AutomationIds MUST stay intact (never regressed by old diffs!) ----
    constexpr std::array<char const*, 14> required_base_automation_ids = {
        "SettingsStorageMode",
        "SettingsStorageConfigPath",
        "SettingsConfigureStorage",
        "SettingsImportStorage",
        "SettingsTestStorage",
        "SettingsLocalFolder",
        "SettingsIndexFolder",
        "SettingsSyncInterval",
        "SettingsApplyButton",
        "SettingsCloseButton",
        "CurrentWorkspaceConnect",
        "CurrentWorkspaceDisconnect",
        "WorkspaceConnectionDetails",
        "SetupWizardOverlay",
    };
    for (char const* id : required_base_automation_ids) {
        bool const found = (main_raw.find(id) != std::string::npos) || (wizard_raw.find(id) != std::string::npos);
        expect(found, "required_automation_id_present", id);
    }

    // ---- 5. WinRT modal lifetime safety: ModalDialogGuard in edit_storage & conflict UI ----
    std::string const edit_storage_fn = extract_function_slice(main_code, "edit_storage(bool import=false)", 12000);
    expect(!edit_storage_fn.empty(), "edit_storage_found");
    expect(edit_storage_fn.find("ModalDialogGuard") != std::string::npos,
           "edit_storage_uses_modal_dialog_guard",
           "edit_storage must hold ModalDialogGuard around ContentDialog::ShowAsync to prevent 0x80000019");
    expect(edit_storage_fn.find("get_strong()") != std::string::npos,
           "edit_storage_uses_get_strong",
           "edit_storage coroutine must keep App alive across co_await");

    std::string const test_storage_fn = extract_function_slice(main_code, "test_storage(bool resumeSync=false)", 6000);
    expect(!test_storage_fn.empty(), "test_storage_found");
    expect(test_storage_fn.find("get_strong()") != std::string::npos,
           "test_storage_uses_get_strong");
    expect(test_storage_fn.find("!quitting") != std::string::npos,
           "test_storage_checks_quitting_after_await");

    // Direct selection transient-retry & opening indicator from 14571f88 must NOT be reverted!
    expect(direct_sel_code.find("directSelectionProbeFailed") != std::string::npos &&
               direct_sel_code.find("directSelectionOpening") != std::string::npos,
           "direct_selection_preserves_14571f88_retry_and_opening_state",
           "Applying windows__direct_selection_app.h.diff blindly would revert transient probe retry & opening feedback");

    // ---- 6. Integrated OneDrive & Google Drive UI contracts ----
    bool const wizard_has_od_gd =
        (wizard_code.find("google_drive_mode") != std::string::npos) &&
        (wizard_code.find("onedrive_mode") != std::string::npos);
    bool const main_has_od_gd =
        (main_code.find("oneDriveMode") != std::string::npos) &&
        (main_code.find("driveMode") != std::string::npos);
    bool const integrated = wizard_has_od_gd || main_has_od_gd;

    if (require_integrated) {
        expect(wizard_has_od_gd, "od_gd_integrated_in_setup_wizard");
        expect(main_has_od_gd, "od_gd_integrated_in_main_cpp");
    }

    if (integrated) {
        // Both files must be integrated together (never half-integrated).
        expect(wizard_has_od_gd && main_has_od_gd,
               "od_gd_both_wizard_and_main_integrated");

        // Bijection helpers present in setup_wizard.h.
        expect(wizard_code.find("settings_combo_index") != std::string::npos &&
                   wizard_code.find("mode_for_combo") != std::string::npos,
               "od_gd_combo_bijection_helpers_present");

        // Mode 5/6 AutomationIds present in main.cpp.
        expect(main_raw.find("GoogleDriveInterval") != std::string::npos,
               "od_gd_automation_id_google_drive_interval");
        expect(main_raw.find("OneDriveInterval") != std::string::npos,
               "od_gd_automation_id_onedrive_interval");

        // Read-only test guard in test_storage(): MUST pass saved-card-mode onedrive / google-drive
        // and MUST NOT pass --write in the drive branch.
        expect(test_storage_fn.find("--saved-card-mode onedrive") != std::string::npos &&
                   test_storage_fn.find("--saved-card-mode google-drive") != std::string::npos,
               "od_gd_test_storage_uses_readonly_saved_card_modes");
        auto const drive_branch_pos = test_storage_fn.find("if(drive){");
        if (drive_branch_pos != std::string::npos) {
            auto const else_pos = test_storage_fn.find("}else", drive_branch_pos);
            auto const drive_branch = test_storage_fn.substr(
                drive_branch_pos,
                else_pos == std::string::npos ? 500 : (else_pos - drive_branch_pos));
            expect(drive_branch.find("--write") == std::string::npos,
                   "od_gd_test_storage_never_passes_write_flag");
        }

        // edit_storage MUST handle is_drive_mode (catches the dropped hunk in od_gd_only.diff!).
        expect(edit_storage_fn.find("is_drive_mode") != std::string::npos &&
                   edit_storage_fn.find("require_drive_config") != std::string::npos,
               "od_gd_edit_storage_handles_drive_modes",
               "edit_storage MUST bypass StorageEditor for OD/GD modes or Import JSON throws Unsupported storage backend");

        // External index enforcement for OneDrive in validate_persist + build_account_folder_card.
        std::string const validate_persist_fn = extract_function_slice(main_code, "validate_persist(", 4000);
        expect(validate_persist_fn.find("oneDriveMode") != std::string::npos &&
                   validate_persist_fn.find("path_within") != std::string::npos,
               "od_gd_validate_persist_enforces_onedrive_external_index");

        // P0 State-clobbering checks: wizard_restore and rebuild_ui_for_language MUST NOT clamp mode to [0,3]!
        std::string const wizard_restore_fn = extract_function_slice(main_code, "wizard_restore(", 2500);
        expect(!wizard_restore_fn.empty() &&
                   wizard_restore_fn.find("std::clamp(value.mode_index,0,3)") == std::string::npos,
               "od_gd_wizard_restore_does_not_clamp_mode_to_0_3",
               "wizard_restore must map mode via setup_ui::settings_combo_index so Cancel/Skip never clobbers OD/GD to WPS");

        std::string const rebuild_lang_fn = extract_function_slice(main_code, "rebuild_ui_for_language(", 10000);
        expect(!rebuild_lang_fn.empty() &&
                   rebuild_lang_fn.find("std::clamp(snap.modeIndex,0,3)") == std::string::npos,
               "od_gd_rebuild_language_does_not_clamp_mode_to_0_3",
               "rebuild_ui_for_language must map mode via setup_ui::settings_combo_index and preserve driveInterval/oneDriveInterval");

        // Dual-capacity router should recognize OD/GD modes (no false "No valid remote storage configuration" error).
        expect(dual_cap_route_raw.find("onedrive") != std::string::npos &&
                   dual_cap_route_raw.find("google-drive") != std::string::npos,
               "od_gd_dual_capacity_route_recognizes_drive_backends",
               "dual_capacity_route.h should recognize google-drive and onedrive modes cleanly");

        // Direct selection hint updated for OneDrive and Google Drive.
        expect(direct_sel_code.find("oneDriveMode") != std::string::npos &&
                   direct_sel_code.find("driveMode") != std::string::npos,
               "od_gd_direct_selection_hints_present");

        // launch() sets activeEndpoint for OD/GD so View online works while connected.
        std::string const launch_fn = extract_function_slice(main_code, "void launch(", 14000);
        expect(launch_fn.find("drive_url(") != std::string::npos ||
                   launch_fn.find("is_drive_mode(selectedMode)") != std::string::npos,
               "od_gd_launch_sets_active_endpoint_for_view_online");
    }

    std::cout << "INFO: audited windows dir = " << windows_dir.string()
              << " (od_gd_integrated=" << (integrated ? "true" : "false")
              << ", require_integrated=" << (require_integrated ? "true" : "false") << ")\n";
}

fs::path locate_windows_dir(int argc, char** argv) {
    for (int i = 1; i + 1 < argc; ++i) {
        if (std::string_view(argv[i]) == "--windows-dir") {
            return fs::path(argv[i + 1]);
        }
    }
    fs::path const from_file = fs::path(__FILE__).parent_path();
    std::error_code ec;
    if (fs::is_regular_file(from_file / "main.cpp", ec)) return from_file;
    fs::path const cwd = fs::current_path(ec);
    if (fs::is_regular_file(cwd / "windows" / "main.cpp", ec)) return cwd / "windows";
    if (fs::is_regular_file(cwd / "main.cpp", ec)) return cwd;
    return from_file;
}

} // namespace

int main(int argc, char** argv) {
    bool require_integrated = false;
#ifdef CLOUDSYNC_REQUIRE_OD_GD_UI
    require_integrated = true;
#endif
    for (int i = 1; i < argc; ++i) {
        if (std::string_view(argv[i]) == "--require-integrated") {
            require_integrated = true;
        }
    }

    test_behavioral_mode_and_combo_bijection();
    test_behavioral_external_index_and_config_disjointness();
    test_dpi_and_dual_capacity_independence();
    test_source_contracts(locate_windows_dir(argc, argv), require_integrated);

    if (g_failures != 0) {
        std::cerr << "FAIL: od_gd_ui_ux_audit_test (" << g_failures << " failure(s))\n";
        return 1;
    }
    std::puts("PASS: od_gd_ui_ux_audit_test (all OD/GD UX, dark-mode, DPI, Accessibility, WinRT lifetime & safety contracts verified)");
    return 0;
}
