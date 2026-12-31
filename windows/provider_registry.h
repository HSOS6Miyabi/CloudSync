// Single canonical constexpr storage provider capability table for CloudSync.
//
// Zero WinUI / WinRT dependencies.
// Note: Persisted WorkspaceMode integer 4 is intentionally reserved/unsupported.
#pragma once

#ifndef CLOUDSYNC_PROVIDER_REGISTRY_H
#define CLOUDSYNC_PROVIDER_REGISTRY_H

#include <array>
#include <cstddef>
#include <optional>
#include <span>
#include <string_view>

namespace provider_registry {

enum class WorkspaceMode : int {
    Server = 0,
    Direct = 1,
    Restic = 2,
    Wps = 3,
    // 4 is intentionally unassigned/unsupported in persisted settings.
    GoogleDrive = 5,
    OneDrive = 6,
};

struct ProviderDescriptor {
    WorkspaceMode mode;
    int combo_index;
    int wizard_card_order;
    bool is_cloud_drive;
    std::wstring_view cli_subcommand;
    std::wstring_view backend_id;
    std::wstring_view default_config_filename;
    std::wstring_view display_name_en;
    std::wstring_view display_name_zh;

    // Capability flags
    bool supports_cloud_files;
    bool supports_detach;
    bool supports_remote_quota;
    bool supports_selective_sync;
    bool supports_processor_policy;
    bool supports_file_history;
    bool uses_storage_json;
    bool requires_restic_password;
    bool supports_web_portal;
    bool deletion_propagation_opt_in;

    // Recycle-bin capability labels
    std::wstring_view recycle_bin_en;
    std::wstring_view recycle_bin_zh;
    // The backend persists a stable ID and a separate physical leaf.
    bool supports_extension_map = false;
};

inline constexpr std::array<ProviderDescriptor, 6> kProviders = {{
    ProviderDescriptor{
        WorkspaceMode::Server,
        /*combo_index=*/0,
        /*wizard_card_order=*/0,
        /*is_cloud_drive=*/false,
        /*cli_subcommand=*/L"client",
        /*backend_id=*/L"server",
        /*default_config_filename=*/L"",
        /*display_name_en=*/L"CloudSync Server",
        /*display_name_zh=*/L"CloudSync 服务器",
        /*supports_cloud_files=*/true,
        /*supports_detach=*/true,
        /*supports_remote_quota=*/true,
        /*supports_selective_sync=*/true,
        /*supports_processor_policy=*/true,
        /*supports_file_history=*/true,
        /*uses_storage_json=*/false,
        /*requires_restic_password=*/false,
        /*supports_web_portal=*/true,
        /*deletion_propagation_opt_in=*/false,
        /*recycle_bin_en=*/L"Server history (original-object recycle not verified)",
        /*recycle_bin_zh=*/L"服务端历史（原对象回收尚未验证）",
    },
    ProviderDescriptor{
        WorkspaceMode::Direct,
        /*combo_index=*/1,
        /*wizard_card_order=*/1,
        /*is_cloud_drive=*/false,
        /*cli_subcommand=*/L"direct",
        /*backend_id=*/L"direct",
        /*default_config_filename=*/L"storage.json",
        /*display_name_en=*/L"Direct storage",
        /*display_name_zh=*/L"直连存储",
        /*supports_cloud_files=*/false,
        /*supports_detach=*/false,
        /*supports_remote_quota=*/true,
        /*supports_selective_sync=*/true,
        /*supports_processor_policy=*/false,
        /*supports_file_history=*/false,
        /*uses_storage_json=*/true,
        /*requires_restic_password=*/false,
        /*supports_web_portal=*/false,
        /*deletion_propagation_opt_in=*/true,
        /*recycle_bin_en=*/L"No verified common remote Trash (depends on storage backend)",
        /*recycle_bin_zh=*/L"无已验证的统一远端回收站（取决于存储后端）",
    },
    ProviderDescriptor{
        WorkspaceMode::Restic,
        /*combo_index=*/2,
        /*wizard_card_order=*/3,
        /*is_cloud_drive=*/false,
        /*cli_subcommand=*/L"restic",
        /*backend_id=*/L"restic",
        /*default_config_filename=*/L"storage.json",
        /*display_name_en=*/L"Restic repository",
        /*display_name_zh=*/L"Restic 备份仓库",
        /*supports_cloud_files=*/true,
        /*supports_detach=*/true,
        /*supports_remote_quota=*/false,
        /*supports_selective_sync=*/false,
        /*supports_processor_policy=*/false,
        /*supports_file_history=*/true,
        /*uses_storage_json=*/true,
        /*requires_restic_password=*/true,
        /*supports_web_portal=*/false,
        /*deletion_propagation_opt_in=*/false,
        /*recycle_bin_en=*/L"Restic snapshots (not an original-object Recycle Bin)",
        /*recycle_bin_zh=*/L"Restic 快照（非原对象回收站）",
    },
    ProviderDescriptor{
        WorkspaceMode::Wps,
        /*combo_index=*/3,
        /*wizard_card_order=*/2,
        /*is_cloud_drive=*/false,
        /*cli_subcommand=*/L"wps",
        /*backend_id=*/L"wps",
        /*default_config_filename=*/L"wps.json",
        /*display_name_en=*/L"WPS 365",
        /*display_name_zh=*/L"WPS 365",
        /*supports_cloud_files=*/true,
        /*supports_detach=*/true,
        /*supports_remote_quota=*/true,
        /*supports_selective_sync=*/false,
        /*supports_processor_policy=*/false,
        /*supports_file_history=*/true,
        /*uses_storage_json=*/true,
        /*requires_restic_password=*/false,
        /*supports_web_portal=*/true,
        /*deletion_propagation_opt_in=*/false,
        /*recycle_bin_en=*/L"WPS 365 cloud Recycle Bin (original-object restore not verified)",
        /*recycle_bin_zh=*/L"WPS 365 云回收站（原对象恢复尚未验证）",
        /*supports_extension_map=*/true,
    },
    ProviderDescriptor{
        WorkspaceMode::GoogleDrive,
        /*combo_index=*/4,
        /*wizard_card_order=*/4,
        /*is_cloud_drive=*/true,
        /*cli_subcommand=*/L"google-drive",
        /*backend_id=*/L"google-drive",
        /*default_config_filename=*/L"google-drive.json",
        /*display_name_en=*/L"Google Drive",
        /*display_name_zh=*/L"Google Drive",
        /*supports_cloud_files=*/false,
        /*supports_detach=*/false,
        /*supports_remote_quota=*/true,
        /*supports_selective_sync=*/true,
        /*supports_processor_policy=*/false,
        /*supports_file_history=*/false,
        /*uses_storage_json=*/true,
        /*requires_restic_password=*/false,
        /*supports_web_portal=*/true,
        /*deletion_propagation_opt_in=*/false,
        /*recycle_bin_en=*/L"Google Drive Trash (remote deletion off; local archive in .cloudsync-work)",
        /*recycle_bin_zh=*/L"Google Drive 回收站（远端删除关闭；本地归档在 .cloudsync-work）",
        /*supports_extension_map=*/true,
    },
    ProviderDescriptor{
        WorkspaceMode::OneDrive,
        /*combo_index=*/5,
        /*wizard_card_order=*/5,
        /*is_cloud_drive=*/true,
        /*cli_subcommand=*/L"onedrive",
        /*backend_id=*/L"onedrive",
        /*default_config_filename=*/L"onedrive.json",
        /*display_name_en=*/L"Microsoft OneDrive",
        /*display_name_zh=*/L"Microsoft OneDrive",
        /*supports_cloud_files=*/false,
        /*supports_detach=*/false,
        /*supports_remote_quota=*/true,
        /*supports_selective_sync=*/true,
        /*supports_processor_policy=*/false,
        /*supports_file_history=*/false,
        /*uses_storage_json=*/true,
        /*requires_restic_password=*/false,
        /*supports_web_portal=*/true,
        /*deletion_propagation_opt_in=*/false,
        /*recycle_bin_en=*/L"OneDrive Recycle Bin (remote deletion off; local archive in .cloudsync-work/onedrive-previous-*)",
        /*recycle_bin_zh=*/L"OneDrive 回收站（远端删除关闭；本地归档在 .cloudsync-work/onedrive-previous-*）",
        /*supports_extension_map=*/true,
    },
}};

[[nodiscard]] constexpr std::span<ProviderDescriptor const> all_providers() noexcept {
    return kProviders;
}

[[nodiscard]] constexpr ProviderDescriptor const* try_descriptor(WorkspaceMode mode) noexcept {
    for (auto const& entry : kProviders) {
        if (entry.mode == mode) {
            return &entry;
        }
    }
    return nullptr;
}

[[nodiscard]] constexpr ProviderDescriptor const& descriptor(WorkspaceMode mode) noexcept {
    if (auto const* found = try_descriptor(mode)) {
        return *found;
    }
    return kProviders[0];
}

[[nodiscard]] constexpr std::optional<WorkspaceMode> from_persisted_int(int value) noexcept {
    for (auto const& entry : kProviders) {
        if (static_cast<int>(entry.mode) == value) {
            return entry.mode;
        }
    }
    return std::nullopt;
}

[[nodiscard]] constexpr bool is_valid_persisted_int(int value) noexcept {
    return from_persisted_int(value).has_value();
}

[[nodiscard]] constexpr std::optional<WorkspaceMode> from_combo_index(int index) noexcept {
    for (auto const& entry : kProviders) {
        if (entry.combo_index == index) {
            return entry.mode;
        }
    }
    return std::nullopt;
}

[[nodiscard]] constexpr std::optional<WorkspaceMode> from_backend_id(std::wstring_view id) noexcept {
    for (auto const& entry : kProviders) {
        if (entry.backend_id == id) {
            return entry.mode;
        }
    }
    return std::nullopt;
}

// Compile-time table integrity assertions.
static_assert(all_providers().size() == 6);
static_assert(!is_valid_persisted_int(4));
static_assert(!is_valid_persisted_int(-1));
static_assert(!is_valid_persisted_int(7));
static_assert(from_persisted_int(0) == WorkspaceMode::Server);
static_assert(from_persisted_int(5) == WorkspaceMode::GoogleDrive);
static_assert(from_persisted_int(6) == WorkspaceMode::OneDrive);
static_assert(from_combo_index(4) == WorkspaceMode::GoogleDrive);
static_assert(from_combo_index(5) == WorkspaceMode::OneDrive);
static_assert(!from_combo_index(6).has_value());
static_assert(from_backend_id(L"google-drive") == WorkspaceMode::GoogleDrive);
static_assert(from_backend_id(L"onedrive") == WorkspaceMode::OneDrive);
static_assert(descriptor(WorkspaceMode::Restic).requires_restic_password);
static_assert(descriptor(WorkspaceMode::Direct).deletion_propagation_opt_in);
static_assert(descriptor(WorkspaceMode::Server).supports_processor_policy);

} // namespace provider_registry

#endif // CLOUDSYNC_PROVIDER_REGISTRY_H
