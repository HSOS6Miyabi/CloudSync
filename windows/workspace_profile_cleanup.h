#pragma once
#include "workspace_name_reuse.h"
#include <vector>

namespace workspace_cleanup {
// Never enumerate credentials or delete keys. Keep Root/State and retirement
// records for binding checks, even when a display name has since been reused.
inline constexpr const wchar_t* removable[] = {
    L"Server", L"StorageConfig", L"RepositoryLabel", L"RemoteCheck", L"NativeCloud",
    L"DirectInitialize", L"DirectMtime", L"DirectDelete", L"Cloud", L"Transport",
    L"Parallelism", L"WpsInterval", L"Interval", L"NotifyError", L"NotifyComplete",
    L"MountCacheMode", L"MountCacheSize", L"MountNetwork", L"MountReadOnly",
    L"pause_hydration", L"AutomaticUpdates", L"UiLanguage", L"SetupWizardCompleted",
    L"SetupWizardSkipped", L"Mode"
};

inline void check(bool ok) {
    if (!ok) throw std::runtime_error("Retired workspace settings could not be verified");
}

inline void check_retired(HKEY key) {
    check(workspace_reuse::read(key, L"WorkspaceRetiredV1") == L"1");
    for (auto name : {L"WorkspaceRetirementPendingV1", L"WorkspaceRetirementRecoveryV1",
                      L"SetupWizardPendingDirect", L"SetupWizardPendingWps", L"ManagedLocalManualV1"}) {
        check(RegQueryValueExW(key, name, nullptr, nullptr, nullptr, nullptr) == ERROR_FILE_NOT_FOUND);
    }
    for (auto name : {L"RegisteredRoot", L"RegisteredState"}) {
        wchar_t empty = 1;
        DWORD bytes = sizeof(empty), type{};
        auto rc = RegQueryValueExW(key, name, nullptr, &type, reinterpret_cast<BYTE*>(&empty), &bytes);
        check(rc == ERROR_FILE_NOT_FOUND ||
              (rc == ERROR_SUCCESS && type == REG_SZ && bytes == sizeof(empty) && !empty));
    }
}

inline std::vector<const wchar_t*> selected(HKEY key) {
    std::vector<const wchar_t*> result;
    for (auto name : removable) {
        DWORD type{};
        auto rc = RegQueryValueExW(key, name, nullptr, &type, nullptr, nullptr);
        if (rc == ERROR_FILE_NOT_FOUND) continue;
        check(rc == ERROR_SUCCESS && type == REG_SZ);
        result.push_back(name);
    }
    return result;
}

inline bool has_settings(HKEY parent, const std::wstring& id) {
    if (!workspace_name_ui::valid_syntax(id) || id == L"default") return false;
    workspace_reuse::Key key;
    check(RegOpenKeyExW(parent, id.c_str(), 0, KEY_QUERY_VALUE, &key.handle) == ERROR_SUCCESS);
    return !selected(key.handle).empty();
}

// Caller serializes this operation with retirement and profile startup. Check
// both stores before the first mutation. An interrupted sweep can be retried.
template<class Query>
size_t clear_settings(HKEY parent, const std::wstring& id, Query query) {
    check(workspace_name_ui::valid_syntax(id) && id != L"default");
    workspace_reuse::Key key;
    check(RegOpenKeyExW(parent, id.c_str(), 0, KEY_QUERY_VALUE | KEY_SET_VALUE, &key.handle) == ERROR_SUCCESS);
    check_retired(key.handle);
    check(query(id) == workspace_reuse::State::retired);
    check_retired(key.handle);
    auto names = selected(key.handle);
    for (auto name : names) check(RegDeleteValueW(key.handle, name) == ERROR_SUCCESS);
    if (!names.empty()) check(RegFlushKey(key.handle) == ERROR_SUCCESS);
    check_retired(key.handle);
    check(selected(key.handle).empty());
    return names.size();
}
}
