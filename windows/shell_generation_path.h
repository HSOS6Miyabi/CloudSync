#pragma once
#include <filesystem>
#include <string>

namespace cloudsync::shell_generation {
// Only the installer's exact reserved layout opts into the new lookup.
// Old modules and portable/signed layouts keep their adjacent Desktop path.
inline std::filesystem::path desktop_from_module(const std::filesystem::path& module) {
    auto parent = module.parent_path();
    const auto generations = parent.parent_path();
    const auto generation = parent.filename().wstring();
    const auto name = module.filename().wstring();
    if (module.is_absolute() &&
        (name == L"CloudSyncShell.dll" || name == L"CloudSyncShellHost.exe") &&
        generations.filename() == L"shell-generations" &&
        generation.size() == 64 &&
        generation.find_first_not_of(L"0123456789abcdef") == std::wstring::npos) {
        return generations.parent_path() / L"CloudSyncDesktop.exe";
    }
    return parent / L"CloudSyncDesktop.exe";
}
}
