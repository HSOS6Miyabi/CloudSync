#pragma once
// Pure shell-link path and registry-value rules. The registry reader, actual
// directory qualification, canonicalization, dialogs and link creation remain
// in shell_links.h. No OS paths are opened by these inline rules themselves.
#include <windows.h>
#include <algorithm>
#include <cwchar>
#include <cwctype>
#include <filesystem>
#include <string>
#include <utility>
#include <vector>

namespace shell_links {
namespace fs = std::filesystem;

inline constexpr wchar_t kDesktopKey[] = L"Software\\CloudSync\\Desktop";
inline constexpr wchar_t kProfilesKey[] = L"Software\\CloudSync\\Desktop\\Profiles";
inline constexpr wchar_t const* kProfileRootValueNames[] = { L"Root", L"RegisteredRoot" };

inline std::wstring strip_ext_prefix(std::wstring p) {
    if (p.rfind(L"\\\\?\\UNC\\", 0) == 0) return L"\\\\" + p.substr(8);
    if (p.rfind(L"\\\\?\\", 0) == 0) return p.substr(4);
    return p;
}

inline std::wstring to_forward(std::wstring p) {
    p = strip_ext_prefix(std::move(p));
    for (auto& c : p) if (c == L'\\') c = L'/';
    return p;
}

inline std::wstring lower_w(std::wstring s) {
    std::transform(s.begin(), s.end(), s.begin(), [](wchar_t c) { return static_cast<wchar_t>(towlower(c)); });
    return s;
}

inline bool same_prefix_ci(std::wstring const& path, std::wstring const& root, std::wstring* restOut = nullptr) {
    auto r = root;
    while (r.size() > 3 && r.back() == L'/') r.pop_back();
    if (r.empty() || path.size() < r.size()) return false;
    if (CompareStringOrdinal(path.data(), static_cast<int>(r.size()), r.data(), static_cast<int>(r.size()), TRUE) != CSTR_EQUAL)
        return false;
    if (path.size() == r.size()) {
        if (restOut) restOut->clear();
        return true;
    }
    if (path[r.size()] != L'/') return false;
    if (restOut) *restOut = path.substr(r.size() + 1);
    return true;
}

// Registry failure (including the wrong value type) never supplies a value.
// Keep the existing exact retired marker and Root/RegisteredRoot ordering.
inline bool profile_is_retired(bool readSucceeded, wchar_t const* value) noexcept {
    return readSucceeded && std::wcscmp(value, L"1") == 0;
}

template<typename IsDirectory>
inline void append_profile_root(std::vector<fs::path>& roots, bool readSucceeded,
                                wchar_t const* value, IsDirectory&& isDirectory) {
    if (!readSucceeded || !value[0]) return;
    fs::path p(value);
    if (!isDirectory(p)) return;
    auto norm = lower_w(to_forward(p.lexically_normal().wstring()));
    while (norm.size() > 3 && norm.back() == L'/') norm.pop_back();
    for (auto const& existing : roots) {
        auto en = lower_w(to_forward(existing.lexically_normal().wstring()));
        while (en.size() > 3 && en.back() == L'/') en.pop_back();
        if (en == norm) return;
    }
    roots.push_back(std::move(p));
}

inline fs::path find_containing_sync_root(fs::path const& candidate, std::vector<fs::path> const& roots) {
    auto cStr = to_forward(candidate.lexically_normal().wstring());
    for (auto const& r : roots) {
        std::wstring rest;
        if (same_prefix_ci(cStr, to_forward(r.lexically_normal().wstring()), &rest) && !rest.empty())
            return r;
    }
    return {};
}

inline fs::path default_dialog_folder(fs::path const& sourcePath, std::vector<fs::path> const& roots) {
    if (!roots.empty()) {
        if (!find_containing_sync_root(sourcePath, roots).empty()) {
            return sourcePath.parent_path();
        }
        return roots.front();
    }
    return sourcePath.parent_path();
}

// Called after the existing weakly-canonical/lexical fallback in shell_links.h.
inline std::wstring format_strm_target_from_normalized(fs::path const& resolved,
    fs::path const& rootNorm, fs::path const& parentNorm) {
    auto resS = to_forward(resolved.wstring());
    auto rootS = to_forward(rootNorm.wstring());
    auto parentS = to_forward(parentNorm.wstring());
    std::wstring relToRoot;
    if (same_prefix_ci(resS, rootS, &relToRoot)) {
        std::wstring relToParent;
        if (same_prefix_ci(resS, parentS, &relToParent) && !relToParent.empty())
            return relToParent;
        return relToRoot.empty() ? L"/" : (L"/" + relToRoot);
    }
    return strip_ext_prefix(resolved.native());
}

} // namespace shell_links
