#pragma once
#include <windows.h>
#include <objbase.h>
#include <optional>
#include <stdexcept>
#include <string>
#include "workspace_name_syntax.h"

namespace workspace_reuse {
enum class State { unknown, active, retired, pending, unregistered };
struct Key {
    HKEY handle{};
    Key() = default;
    Key(Key const&) = delete;
    Key& operator=(Key const&) = delete;
    ~Key() { if (handle) RegCloseKey(handle); }
};
inline void require(bool ok) {
    if (!ok) throw std::runtime_error("Cannot confirm that the workspace name is available");
}
inline std::optional<std::wstring> read(HKEY key, const wchar_t* value) {
    wchar_t data[65]{};
    DWORD bytes = sizeof(data), type{};
    auto rc = RegQueryValueExW(key, value, nullptr, &type, reinterpret_cast<BYTE*>(data), &bytes);
    if (rc == ERROR_FILE_NOT_FOUND) return {};
    require(rc == ERROR_SUCCESS && type == REG_SZ && bytes >= sizeof(wchar_t) &&
        bytes % sizeof(wchar_t) == 0 && data[bytes / sizeof(wchar_t) - 1] == 0);
    std::wstring s(data, bytes / sizeof(wchar_t) - 1);
    require(workspace_name_ui::valid_syntax(s));
    return s;
}
inline constexpr auto display = L"WorkspaceDisplayNameV1";
inline std::wstring label(HKEY parent, const std::wstring& id) {
    try {
        Key k;
        if (RegOpenKeyExW(parent, id.c_str(), 0, KEY_QUERY_VALUE, &k.handle) == ERROR_SUCCESS) {
            auto name = read(k.handle, display);
            if (name && *name != L"default") return *name;
        }
    } catch (...) {}
    return id;
}

// Only display names can be reused. Each generation gets an independent
// registry key, CLI profile, IPC endpoint, notification target and storage.
template<class Query>
std::wstring reserve(HKEY parent, const std::wstring& name, Query query) {
    require(workspace_name_ui::valid_syntax(name) && name != L"default");
    // Serialize aliases across chooser and settings processes, including
    // simultaneous sessions. A busy reservation can be retried.
    struct Gate {
        HANDLE h = CreateMutexW(nullptr, FALSE, L"Global\\CloudSync.WorkspaceDisplayNameV1");
        ~Gate() { if (h) CloseHandle(h); }
    } guard;
    require(guard.h && GetLastError() != ERROR_ALREADY_EXISTS);
    bool original = false;
    for (DWORD i = 0;; ++i) {
        wchar_t buf[256]{};
        DWORD length = 256;
        auto rc = RegEnumKeyExW(parent, i, buf, &length, nullptr, nullptr, nullptr, nullptr);
        if (rc == ERROR_NO_MORE_ITEMS) break;
        require(rc == ERROR_SUCCESS);
        std::wstring id(buf, length);
        require(workspace_name_ui::valid_syntax(id) && id != L"default");
        Key k;
        require(RegOpenKeyExW(parent, id.c_str(), 0, KEY_QUERY_VALUE, &k.handle) == ERROR_SUCCESS);
        auto alias = read(k.handle, display);
        if (id == name) {
            require(!alias);
            original = true;
        } else if (alias != name) continue;
        require(read(k.handle, L"WorkspaceRetiredV1") == L"1" &&
            !read(k.handle, L"WorkspaceRetirementPendingV1") && query(id) == State::retired);
    }
    require(original);
    GUID guid{};
    require(SUCCEEDED(CoCreateGuid(&guid)));
    std::wstring id = L"ws-";
    constexpr auto digits = L"0123456789abcdef";
    auto data = reinterpret_cast<const unsigned char*>(&guid);
    for (size_t i = 0; i < sizeof(guid); ++i) {
        id += digits[data[i] >> 4];
        id += digits[data[i] & 15];
    }
    require(query(id) == State::unregistered);
    Key fresh;
    DWORD disposition{};
    auto create = [&](DWORD options) {
        return RegCreateKeyExW(parent, id.c_str(), 0, nullptr, options, KEY_SET_VALUE, nullptr, &fresh.handle, &disposition);
    };
    auto rc = create(REG_OPTION_NON_VOLATILE);
    if (rc == ERROR_CHILD_MUST_BE_VOLATILE) rc = create(REG_OPTION_VOLATILE);
    require(rc == ERROR_SUCCESS && disposition == REG_CREATED_NEW_KEY);
    require(RegSetValueExW(fresh.handle, display, 0, REG_SZ, reinterpret_cast<const BYTE*>(name.c_str()),
        static_cast<DWORD>((name.size() + 1) * sizeof(wchar_t))) == ERROR_SUCCESS);
    return id;
}
}
