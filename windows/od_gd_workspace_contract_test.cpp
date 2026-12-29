#include "od_gd_workspace_contract.h"
#include "provider_recycle_capability_view_r2.h"

#include <cstdlib>
#include <iostream>
#include <map>
#include <string>
#include <string_view>
#include <vector>

namespace {

int g_checks = 0;

void require(bool condition, char const* message) {
    ++g_checks;
    if (!condition) {
        std::cerr << "FAIL: " << message << "\n";
        std::exit(1);
    }
}

void test_mode_identity_helpers() {
    using namespace od_gd_workspace_contract;

    // Compile-time invariants.
    static_assert(!is_drive_mode(server_mode));
    static_assert(!is_drive_mode(direct_mode));
    static_assert(!is_drive_mode(restic_mode));
    static_assert(!is_drive_mode(wps_mode));
    static_assert(!is_drive_mode(4));  // reserved/unsupported
    static_assert(is_drive_mode(google_drive_mode));
    static_assert(is_drive_mode(onedrive_mode));
    static_assert(!is_drive_mode(7));

    static_assert(is_google_drive_mode(google_drive_mode));
    static_assert(!is_google_drive_mode(onedrive_mode));
    static_assert(is_onedrive_mode(onedrive_mode));
    static_assert(!is_onedrive_mode(google_drive_mode));

    static_assert(mode_for_combo(settings_combo_index(google_drive_mode)) == google_drive_mode);
    static_assert(mode_for_combo(settings_combo_index(onedrive_mode)) == onedrive_mode);
    static_assert(settings_combo_index(google_drive_mode) == 4);
    static_assert(settings_combo_index(onedrive_mode) == 5);

    static_assert(expected_backend_name(onedrive_mode) == L"onedrive");
    static_assert(expected_backend_name(google_drive_mode) == L"google-drive");
    static_assert(expected_backend_name(wps_mode) == L"wps");
    static_assert(expected_backend_name(direct_mode).empty());
    static_assert(expected_backend_name(4).empty());

    static_assert(matches_expected_backend(onedrive_mode, L"onedrive"));
    static_assert(!matches_expected_backend(onedrive_mode, L"google-drive"));
    static_assert(matches_expected_backend(google_drive_mode, L"google-drive"));
    static_assert(!matches_expected_backend(google_drive_mode, L"onedrive"));
    static_assert(!matches_expected_backend(direct_mode, L"local"));

    static_assert(online_portal_url(onedrive_mode) == L"https://www.microsoft365.com/launch/onedrive/");
    static_assert(online_portal_url(google_drive_mode) == L"https://drive.google.com/");
    static_assert(online_portal_url(direct_mode).empty());
    static_assert(online_portal_url(4).empty());

    // Display names (bilingual).
    require(workspace_mode_display_name(onedrive_mode, false) == L"Microsoft OneDrive (Personal and Business)",
            "OneDrive EN display name");
    require(workspace_mode_display_name(onedrive_mode, true) == L"Microsoft OneDrive（个人版和企业版）",
            "OneDrive ZH display name");
    require(workspace_mode_display_name(google_drive_mode, false) == L"Google Drive",
            "Google Drive EN display name");
    require(workspace_mode_display_name(google_drive_mode, true) == L"Google Drive",
            "Google Drive ZH display name");
    require(workspace_mode_display_name(wps_mode, false) == L"WPS 365", "WPS display name");
    require(workspace_mode_display_name(99, false) == L"Not configured", "Unknown EN display name");
    require(workspace_mode_display_name(99, true) == L"未配置", "Unknown ZH display name");
}

void test_recommended_onedrive_index_path() {
    using namespace od_gd_workspace_contract;

    const auto path = recommended_onedrive_index_path(L"C:\\Users\\Alice\\AppData\\Local", L"work-od");
    require(path == L"C:\\Users\\Alice\\AppData\\Local\\CloudSync\\OneDrive\\work-od",
            "Recommended OneDrive external index path");

    // Handles trailing slash, forward slashes, and whitespace trimming.
    const auto normalized = recommended_onedrive_index_path(L"  D:/Users/Bob/AppData/Local/  ", L" default ");
    require(normalized == L"D:\\Users\\Bob\\AppData\\Local\\CloudSync\\OneDrive\\default",
            "Recommended OneDrive path normalization");

    // Rejects empty/relative base or traversal profile segments.
    require(recommended_onedrive_index_path(L"", L"default").empty(), "Empty LOCALAPPDATA rejected");
    require(recommended_onedrive_index_path(L"relative\\AppData", L"default").empty(), "Relative LOCALAPPDATA rejected");
    require(recommended_onedrive_index_path(L"C:\\AppData\\Local", L"").empty(), "Empty profile rejected");
    require(recommended_onedrive_index_path(L"C:\\AppData\\Local", L"..").empty(), "Dot-dot profile rejected");
    require(recommended_onedrive_index_path(L"C:\\AppData\\Local", L"a\\b").empty(), "Backslash profile rejected");
    require(recommended_onedrive_index_path(L"C:\\AppData\\Local", L"a/b").empty(), "Slash profile rejected");
    require(recommended_onedrive_index_path(L"C:\\AppData\\Local", L"a:b").empty(), "Colon profile rejected");

    // Recommended index selection check (case-insensitive + empty default).
    require(is_recommended_onedrive_index_selected(L"", L"C:\\Users\\Alice\\AppData\\Local", L"work-od"),
            "Empty state selects recommended OneDrive index");
    require(is_recommended_onedrive_index_selected(
                L"c:/users/alice/appdata/local/cloudsync/onedrive/work-od/",
                L"C:\\Users\\Alice\\AppData\\Local",
                L"work-od"),
            "Case-insensitive match for recommended OneDrive index");
    require(!is_recommended_onedrive_index_selected(
                L"C:\\CustomIndex\\OneDrive",
                L"C:\\Users\\Alice\\AppData\\Local",
                L"work-od"),
            "Custom external index is distinct from recommended path");
}

void test_path_overlap_and_external_config_validation() {
    using namespace od_gd_workspace_contract;

    // Sibling prefix must NOT be mistaken for containment.
    require(!path_within(L"C:\\Sync2\\file.json", L"C:\\Sync"), "Sibling prefix is not within");
    require(!paths_overlap(L"C:\\Sync", L"C:\\Sync2"), "Sibling directories do not overlap");
    require(path_within(L"c:/sync/sub/file.json", L"C:\\Sync\\"), "Case-insensitive child containment");
    require(path_within(L"\\\\?\\C:\\Sync\\sub\\config.json", L"C:\\Sync"), "Extended prefix containment");
    require(path_within(L"C:\\Other\\..\\Sync\\config.json", L"C:\\Sync"), "Lexical dot-dot normalization");

    // Valid OneDrive layout: separate external state and config outside both.
    require(validate_workspace_paths(
                onedrive_mode,
                L"C:\\Users\\Alice\\OneDriveSync",
                L"C:\\Users\\Alice\\AppData\\Local\\CloudSync\\OneDrive\\work",
                L"C:\\Users\\Alice\\CloudSyncConfigs\\onedrive.json") == PathValidationError::None,
            "Valid OneDrive external paths accepted");

    // OneDrive rejects internal .cloudsync-work/index inside root.
    require(validate_workspace_paths(
                onedrive_mode,
                L"C:\\Users\\Alice\\OneDriveSync",
                L"C:\\Users\\Alice\\OneDriveSync\\.cloudsync-work\\index",
                L"C:\\Users\\Alice\\CloudSyncConfigs\\onedrive.json") == PathValidationError::StateOverlapsRoot,
            "OneDrive rejects state inside root");

    // OneDrive rejects root inside state or state == root.
    require(validate_workspace_paths(
                onedrive_mode,
                L"C:\\Work\\OneDrive\\Docs",
                L"C:\\Work\\OneDrive",
                L"C:\\Configs\\od.json") == PathValidationError::StateOverlapsRoot,
            "OneDrive rejects root inside state");
    require(validate_workspace_paths(
                onedrive_mode,
                L"C:\\Work\\OneDrive",
                L"c:\\work\\onedrive\\",
                L"C:\\Configs\\od.json") == PathValidationError::StateOverlapsRoot,
            "OneDrive rejects state equal to root");

    // OneDrive rejects config inside root OR inside state.
    require(validate_workspace_paths(
                onedrive_mode,
                L"C:\\Users\\Alice\\OneDriveSync",
                L"C:\\Users\\Alice\\AppData\\Local\\CloudSync\\OneDrive\\work",
                L"C:\\Users\\Alice\\OneDriveSync\\onedrive.json") == PathValidationError::ConfigOverlapsRoot,
            "OneDrive rejects config inside root");
    require(validate_workspace_paths(
                onedrive_mode,
                L"C:\\Users\\Alice\\OneDriveSync",
                L"C:\\Users\\Alice\\AppData\\Local\\CloudSync\\OneDrive\\work",
                L"C:\\Users\\Alice\\AppData\\Local\\CloudSync\\OneDrive\\work\\onedrive.json") ==
                PathValidationError::ConfigOverlapsState,
            "OneDrive rejects config inside state");

    // Google Drive allows internal hidden index inside root, and also external state.
    require(validate_workspace_paths(
                google_drive_mode,
                L"C:\\Users\\Alice\\GDriveSync",
                L"C:\\Users\\Alice\\GDriveSync\\.cloudsync-work\\index",
                L"C:\\Users\\Alice\\CloudSyncConfigs\\gdrive.json") == PathValidationError::None,
            "Google Drive allows internal .cloudsync-work/index when config is external");
    require(validate_workspace_paths(
                google_drive_mode,
                L"C:\\Users\\Alice\\GDriveSync",
                L"C:\\Users\\Alice\\AppData\\Local\\CloudSync\\GDrive\\work",
                L"C:\\Users\\Alice\\CloudSyncConfigs\\gdrive.json") == PathValidationError::None,
            "Google Drive allows external state when config is external");

    // Google Drive rejects config inside root (even through dot-dot traversal).
    require(validate_workspace_paths(
                google_drive_mode,
                L"C:\\Users\\Alice\\GDriveSync",
                L"C:\\Users\\Alice\\GDriveSync\\.cloudsync-work\\index",
                L"C:\\Users\\Alice\\GDriveSync\\sub\\gdrive.json") == PathValidationError::ConfigOverlapsRoot,
            "Google Drive rejects config inside root");
    require(validate_workspace_paths(
                google_drive_mode,
                L"C:\\Users\\Alice\\GDriveSync",
                L"C:\\Users\\Alice\\AppData\\Local\\CloudSync\\GDrive\\work",
                L"C:\\Users\\Alice\\Other\\..\\GDriveSync\\gdrive.json") == PathValidationError::ConfigOverlapsRoot,
            "Google Drive rejects dot-dot config inside root");

    // Rejects unsupported modes, relative paths, and control characters.
    require(validate_workspace_paths(direct_mode, L"C:\\R", L"C:\\S", L"C:\\C.json") ==
                PathValidationError::UnsupportedMode,
            "Direct mode rejected by OD/GD path validator");
    require(validate_workspace_paths(onedrive_mode, L"relative\\root", L"C:\\S", L"C:\\C.json") ==
                PathValidationError::InvalidRoot,
            "Relative root rejected");
    require(validate_workspace_paths(onedrive_mode, L"C:\\R", L"relative\\state", L"C:\\C.json") ==
                PathValidationError::InvalidState,
            "Relative state rejected");
    require(validate_workspace_paths(google_drive_mode, L"C:\\R", L"C:\\S", L"C:\\C.json\n") ==
                PathValidationError::InvalidConfig,
            "Control char in config rejected");

    // Bilingual validation messages are non-empty for errors and empty for None.
    require(path_validation_message(PathValidationError::None, onedrive_mode, false).empty(),
            "No message for valid paths");
    require(!path_validation_message(PathValidationError::StateOverlapsRoot, onedrive_mode, true).empty(),
            "ZH message for StateOverlapsRoot");
    require(!path_validation_message(PathValidationError::ConfigOverlapsRoot, google_drive_mode, false).empty(),
            "EN message for ConfigOverlapsRoot");
}

void test_cli_argument_assembly() {
    using namespace od_gd_workspace_contract;

    // 1. OneDrive desktop sync args.
    const auto od_args = build_sync_args(
        onedrive_mode,
        L"C:\\Users\\Alice\\OneDrive Folder",
        L"C:\\Users\\Alice\\AppData\\Local\\CloudSync\\OneDrive\\work",
        L"C:\\Users\\Alice\\Configs\\onedrive.json",
        60,
        L"work");
    require(od_args.has_value(), "OneDrive sync args built");
    require(!has_forbidden_desktop_sync_flag(*od_args, onedrive_mode),
            "OneDrive desktop args never contain forbidden flags");
    const std::vector<std::wstring> expected_od{
        L"--desktop-profile", L"work",
        L"onedrive",
        L"--root", L"C:\\Users\\Alice\\OneDrive Folder",
        L"--state", L"C:\\Users\\Alice\\AppData\\Local\\CloudSync\\OneDrive\\work",
        L"--storage", L"C:\\Users\\Alice\\Configs\\onedrive.json",
        L"--interval", L"60"
    };
    require(*od_args == expected_od, "OneDrive exact CLI argument vector");

    const auto od_cmd = build_sync_command_line(
        onedrive_mode,
        L"C:\\Users\\Alice\\OneDrive Folder",
        L"C:\\Users\\Alice\\AppData\\Local\\CloudSync\\OneDrive\\work",
        L"C:\\Users\\Alice\\Configs\\onedrive.json",
        90);
    require(od_cmd.has_value(), "OneDrive command line built");
    require(od_cmd->find(L"onedrive --root \"C:\\Users\\Alice\\OneDrive Folder\"") == 0,
            "OneDrive command line quotes spaced root");
    require(od_cmd->find(L"--interval 90") != std::wstring::npos, "OneDrive command line includes interval");
    require(od_cmd->find(L"--delete-local") == std::wstring::npos &&
                od_cmd->find(L"--delete-remote") == std::wstring::npos &&
                od_cmd->find(L"--sign-in") == std::wstring::npos &&
                od_cmd->find(L"--initialize") == std::wstring::npos,
            "OneDrive command line omits all forbidden desktop flags");

    // Verify forbidden-flag detector catches every dangerous flag.
    require(has_forbidden_desktop_sync_flag({L"onedrive", L"--delete-local"}, onedrive_mode),
            "Detects --delete-local for OneDrive");
    require(has_forbidden_desktop_sync_flag({L"onedrive", L"--delete-remote"}, onedrive_mode),
            "Detects --delete-remote for OneDrive");
    require(has_forbidden_desktop_sync_flag({L"onedrive", L"--sign-in"}, onedrive_mode),
            "Detects --sign-in for OneDrive");
    require(has_forbidden_desktop_sync_flag({L"onedrive", L"--initialize"}, onedrive_mode),
            "Detects --initialize for OneDrive");

    // 2. Google Drive desktop sync args.
    const auto gd_args = build_sync_args(
        google_drive_mode,
        L"C:\\Users\\Alice\\Google Drive",
        L"C:\\Users\\Alice\\Google Drive\\.cloudsync-work\\index",
        L"C:\\Users\\Alice\\Configs\\google-drive.json",
        120);
    require(gd_args.has_value(), "Google Drive sync args built");
    require(!has_forbidden_desktop_sync_flag(*gd_args, google_drive_mode),
            "Google Drive desktop args never contain deletion flags");
    const std::vector<std::wstring> expected_gd{
        L"google-drive",
        L"--root", L"C:\\Users\\Alice\\Google Drive",
        L"--state", L"C:\\Users\\Alice\\Google Drive\\.cloudsync-work\\index",
        L"--storage", L"C:\\Users\\Alice\\Configs\\google-drive.json",
        L"--interval", L"120"
    };
    require(*gd_args == expected_gd, "Google Drive exact CLI argument vector");
    require(has_forbidden_desktop_sync_flag({L"google-drive", L"--delete-local"}, google_drive_mode),
            "Detects --delete-local for Google Drive");
    require(has_forbidden_desktop_sync_flag({L"google-drive", L"--delete-remote"}, google_drive_mode),
            "Detects --delete-remote for Google Drive");

    // Invalid intervals or overlapping paths refuse to assemble sync args.
    require(!build_sync_args(onedrive_mode, L"C:\\R", L"C:\\S", L"C:\\C.json", 0).has_value(),
            "Interval 0 rejected");
    require(!build_sync_args(google_drive_mode, L"C:\\R", L"C:\\S", L"C:\\C.json", 3601).has_value(),
            "Interval > 3600 rejected");
    require(!build_sync_args(onedrive_mode, L"C:\\R", L"C:\\R\\index", L"C:\\C.json", 60).has_value(),
            "Overlapping OneDrive state refuses sync CLI assembly");
    require(!build_sync_args(google_drive_mode, L"C:\\R", L"C:\\S", L"C:\\R\\gd.json", 60).has_value(),
            "Config inside Google Drive root refuses sync CLI assembly");

    // 3. Strictly read-only storage-test CLI assembly.
    const auto od_test_args = build_storage_test_args(onedrive_mode, L"C:\\Configs\\My OneDrive.json");
    require(od_test_args.has_value(), "OneDrive storage-test args built");
    require(is_readonly_storage_test_args(*od_test_args, onedrive_mode),
            "OneDrive storage-test passes read-only audit");
    const auto od_test_cmd = build_storage_test_command_line(onedrive_mode, L"C:\\Configs\\My OneDrive.json");
    require(od_test_cmd.has_value() &&
                *od_test_cmd == L"storage-test --storage \"C:\\Configs\\My OneDrive.json\" --saved-card-mode onedrive",
            "OneDrive storage-test exact command line");
    require(od_test_cmd->find(L"--write") == std::wstring::npos, "OneDrive storage-test never passes --write");

    const auto gd_test_args = build_storage_test_args(google_drive_mode, L"C:\\Configs\\gd.json");
    require(gd_test_args.has_value(), "Google Drive storage-test args built");
    require(is_readonly_storage_test_args(*gd_test_args, google_drive_mode),
            "Google Drive storage-test passes read-only audit");
    const auto gd_test_cmd = build_storage_test_command_line(google_drive_mode, L"C:\\Configs\\gd.json");
    require(gd_test_cmd.has_value() &&
                *gd_test_cmd == L"storage-test --storage \"C:\\Configs\\gd.json\" --saved-card-mode google-drive",
            "Google Drive storage-test exact command line");
    require(gd_test_cmd->find(L"--write") == std::wstring::npos, "Google Drive storage-test never passes --write");

    // Rejects --write or cross-mode mismatch or invalid mode/path.
    require(!is_readonly_storage_test_args(
                {L"storage-test", L"--storage", L"C:\\gd.json", L"--write", L"--saved-card-mode", L"google-drive"},
                google_drive_mode),
            "Read-only audit rejects --write");
    require(!is_readonly_storage_test_args(*od_test_args, google_drive_mode),
            "Read-only audit rejects cross-backend mismatch");
    require(!build_storage_test_args(direct_mode, L"C:\\direct.json").has_value(),
            "Direct mode rejected by OD/GD storage-test builder");
    require(!build_storage_test_args(onedrive_mode, L"relative.json").has_value(),
            "Relative storage config rejected by storage-test builder");
}

void test_friendly_storage_summary() {
    using namespace od_gd_workspace_contract;

    // OneDrive with explicit root vs Entire drive (EN + ZH).
    const auto od_root_en = friendly_storage_summary(L"onedrive", {{L"root", L"/Documents/Work"}}, false);
    require(od_root_en.has_value() && *od_root_en == L"Microsoft OneDrive · /Documents/Work",
            "OneDrive explicit root EN");
    const auto od_root_zh = friendly_storage_summary(L"onedrive", {{L"root", L"  /Documents/Work  "}}, true);
    require(od_root_zh.has_value() && *od_root_zh == L"Microsoft OneDrive · /Documents/Work",
            "OneDrive explicit root ZH trimmed");
    const auto od_entire_en = friendly_storage_summary(L"onedrive", {}, false);
    require(od_entire_en.has_value() && *od_entire_en == L"Microsoft OneDrive · Entire drive",
            "OneDrive entire drive EN");
    const auto od_entire_zh = friendly_storage_summary(L"onedrive", {{L"root", L"   "}}, true);
    require(od_entire_zh.has_value() && *od_entire_zh == L"Microsoft OneDrive · 整个云盘",
            "OneDrive entire drive ZH");

    // Google Drive: bare, root_id, Shared Drive drive_id, and both.
    const auto gd_bare = friendly_storage_summary(L"google-drive", {}, false);
    require(gd_bare.has_value() && *gd_bare == L"Google Drive", "Google Drive bare summary");
    const auto gd_root_en = friendly_storage_summary(L"google-drive", {{L"root_id", L"1AbCdefFolder"}}, false);
    require(gd_root_en.has_value() && *gd_root_en == L"Google Drive · Folder 1AbCdefFolder",
            "Google Drive root_id EN");
    const auto gd_root_zh = friendly_storage_summary(L"google-drive", {{L"root_id", L"1AbCdefFolder"}}, true);
    require(gd_root_zh.has_value() && *gd_root_zh == L"Google Drive · 文件夹 1AbCdefFolder",
            "Google Drive root_id ZH");
    const auto gd_shared_en = friendly_storage_summary(
        L"google-drive", {{L"drive_id", L"0ASharedDrive"}, {L"root_id", L"1FolderInTeam"}}, false);
    require(gd_shared_en.has_value() &&
                *gd_shared_en == L"Google Drive · Shared Drive 0ASharedDrive · Folder 1FolderInTeam",
            "Google Drive Shared Drive + root_id EN");
    const auto gd_shared_zh = friendly_storage_summary(
        L"google-drive", {{L"drive_id", L"0ASharedDrive"}}, true);
    require(gd_shared_zh.has_value() && *gd_shared_zh == L"Google Drive · 共享云端硬盘 0ASharedDrive",
            "Google Drive Shared Drive ZH");

    // Non-OD/GD backends return nullopt.
    require(!friendly_storage_summary(L"s3", {{L"bucket", L"b"}}, false).has_value(),
            "S3 returns nullopt from OD/GD summary formatter");
    require(!friendly_storage_summary(L"wps", {}, true).has_value(),
            "WPS returns nullopt from OD/GD summary formatter");
}

void test_provider_recycle_capability_descriptors() {
    using namespace provider_recycle;

    // Provider-managed scopes for OneDrive and Google Drive.
    static_assert(valid_scope(Scope{Mode::onedrive, Storage::unknown}));
    static_assert(!valid_scope(Scope{Mode::onedrive, Storage::s3}));
    static_assert(valid_scope(Scope{Mode::google_drive, Storage::unknown}));
    static_assert(!valid_scope(Scope{Mode::google_drive, Storage::local}));
    static_assert(equal(scope_for_workspace_mode(5), Scope{Mode::google_drive, Storage::unknown}));
    static_assert(equal(scope_for_workspace_mode(6), Scope{Mode::onedrive, Storage::unknown}));
    static_assert(equal(scope_for_workspace_mode(3), Scope{Mode::wps, Storage::unknown}));
    static_assert(equal(scope_for_workspace_mode(1, Storage::s3), Scope{Mode::direct, Storage::s3}));

    const ActiveEvidence empty{};

    // OneDrive recycle/restore descriptors (bilingual, honest, no auto-default).
    const Scope od_scope{Mode::onedrive, Storage::unknown};
    require(!can_recycle(od_scope, Direction::local, empty), "OneDrive local recycle not auto-qualified");
    require(!can_recycle(od_scope, Direction::remote, empty), "OneDrive remote recycle not auto-qualified");
    require(!can_restore_original_both_ways(od_scope, empty), "OneDrive restore not auto-qualified");
    require(!default_both_recycle_for_new(od_scope, empty, true), "OneDrive never defaults recycle on");

    const auto od_local = direction_copy(od_scope, Direction::local, empty);
    const auto od_remote = direction_copy(od_scope, Direction::remote, empty);
    const auto od_restore = restore_copy(od_scope, empty);
    require(od_local.en.find(L".cloudsync-work/onedrive-previous-*") != std::wstring_view::npos &&
                od_local.zh.find(L".cloudsync-work/onedrive-previous-*") != std::wstring_view::npos,
            "OneDrive local copy mentions .cloudsync-work/onedrive-previous-*");
    require(od_remote.en.find(L"OneDrive Recycle Bin") != std::wstring_view::npos &&
                od_remote.en.find(L"remote deletion off") != std::wstring_view::npos &&
                od_remote.zh.find(L"OneDrive") != std::wstring_view::npos &&
                od_remote.zh.find(L"关闭远端删除") != std::wstring_view::npos,
            "OneDrive remote copy mentions OneDrive Recycle Bin and remote deletion off");
    require(od_restore.en.find(L"OneDrive Recycle Bin") != std::wstring_view::npos &&
                od_restore.en.find(L".cloudsync-work/onedrive-previous-*") != std::wstring_view::npos &&
                od_restore.zh.find(L".cloudsync-work/onedrive-previous-*") != std::wstring_view::npos,
            "OneDrive restore copy mentions Recycle Bin and local archive path");

    // Google Drive recycle/restore descriptors (bilingual, honest, no auto-default).
    const Scope gd_scope{Mode::google_drive, Storage::unknown};
    require(!can_recycle(gd_scope, Direction::local, empty), "Google Drive local recycle not auto-qualified");
    require(!can_recycle(gd_scope, Direction::remote, empty), "Google Drive remote recycle not auto-qualified");
    require(!can_restore_original_both_ways(gd_scope, empty), "Google Drive restore not auto-qualified");
    require(!default_both_recycle_for_new(gd_scope, empty, true), "Google Drive never defaults recycle on");

    const auto gd_local = direction_copy(gd_scope, Direction::local, empty);
    const auto gd_remote = direction_copy(gd_scope, Direction::remote, empty);
    const auto gd_restore = restore_copy(gd_scope, empty);
    require(gd_local.en.find(L".cloudsync-work") != std::wstring_view::npos &&
                gd_local.zh.find(L".cloudsync-work") != std::wstring_view::npos,
            "Google Drive local copy mentions .cloudsync-work");
    require(gd_remote.en.find(L"Google Drive Trash") != std::wstring_view::npos &&
                gd_remote.en.find(L"remote deletion off") != std::wstring_view::npos &&
                gd_remote.zh.find(L"Google Drive") != std::wstring_view::npos &&
                gd_remote.zh.find(L"关闭远端删除") != std::wstring_view::npos,
            "Google Drive remote copy mentions Google Drive Trash and remote deletion off");
    require(gd_restore.en.find(L"Google Drive Trash") != std::wstring_view::npos &&
                gd_restore.en.find(L".cloudsync-work") != std::wstring_view::npos &&
                gd_restore.zh.find(L".cloudsync-work") != std::wstring_view::npos,
            "Google Drive restore copy mentions Trash and local archive path");

    // Existing WPS / S3 / WebDAV / SFTP / Local rows remain completely untouched.
    require(direction_copy(Scope{Mode::wps, Storage::unknown}, Direction::remote, empty).en == wps_doc.en &&
                direction_copy(Scope{Mode::wps, Storage::unknown}, Direction::local, empty).en == unqualified_local.en &&
                restore_copy(Scope{Mode::wps, Storage::unknown}, empty).en == unqualified_restore.en,
            "WPS recycle rows untouched");
    for (Storage st : {Storage::s3, Storage::webdav, Storage::sftp, Storage::local}) {
        const Scope direct_scope{Mode::direct, st};
        require(direction_copy(direct_scope, Direction::remote, empty).en == direct_general.en &&
                    direction_copy(direct_scope, Direction::local, empty).en == unqualified_local.en &&
                    restore_copy(direct_scope, empty).en == unqualified_restore.en,
                "Direct transport recycle rows untouched");
    }
}

}  // namespace

int main() {
    test_mode_identity_helpers();
    test_recommended_onedrive_index_path();
    test_path_overlap_and_external_config_validation();
    test_cli_argument_assembly();
    test_friendly_storage_summary();
    test_provider_recycle_capability_descriptors();
    std::cout << "OD_GD_WORKSPACE_CONTRACT_TEST_PASS (" << g_checks << " checks)\n";
    return 0;
}
