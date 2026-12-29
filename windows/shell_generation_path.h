#pragma once
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <filesystem>
#include <string>
#include <string_view>

namespace cloudsync::shell_generation {
inline bool equals_ordinal_ci(std::wstring_view a, std::wstring_view b) noexcept {
    if (a.size() != b.size()) return false;
    return CompareStringOrdinal(
        a.data(), static_cast<int>(a.size()),
        b.data(), static_cast<int>(b.size()),
        TRUE) == CSTR_EQUAL;
}
// Only the installer's exact reserved layout opts into the new lookup.
// Old modules and portable/signed layouts keep their adjacent Desktop path.
inline std::filesystem::path desktop_from_module(const std::filesystem::path& module) {
    auto parent = module.parent_path();
    const auto generations = parent.parent_path();
    const auto generation = parent.filename().wstring();
    const auto name = module.filename().wstring();
    const auto generations_name = generations.filename().wstring();
    if (module.is_absolute() &&
        (equals_ordinal_ci(name, L"CloudSyncShell.dll") || equals_ordinal_ci(name, L"CloudSyncShellHost.exe")) &&
        equals_ordinal_ci(generations_name, L"shell-generations") &&
        generation.size() == 64 &&
        generation.find_first_not_of(L"0123456789abcdef") == std::wstring::npos) {
        return generations.parent_path() / L"CloudSyncDesktop.exe";
    }
    return parent / L"CloudSyncDesktop.exe";
}
}
