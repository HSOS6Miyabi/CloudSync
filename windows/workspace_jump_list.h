#pragma once
// Process-independent workspace Jump List lifecycle. Registry metadata only:
// never open credentials, launch a profile, or change its sync configuration.
#include "jump_list.h"
#include "workspace_name_reuse.h"
#include "workspace_entry_route.h"
#include <shellapi.h>
#include <sddl.h>
#include <algorithm>
#include <iterator>
#include <chrono>
#include <cstdint>
#include <optional>
#include <thread>

namespace cloudsync::workspace_jump_list {
inline constexpr wchar_t app_id[] = L"CloudSync.Desktop";
inline constexpr wchar_t suppression_key[] = L"Software\\CloudSync\\JumpList";
struct Workspace {
    std::wstring id, title, generation;
    bool operator==(Workspace const&) const = default;
};
struct Snapshot {
    std::vector<Workspace> workspaces;
    bool chinese = false;
    bool operator==(Snapshot const&) const = default;
};
inline bool missing(LSTATUS s) noexcept {
    return s == ERROR_FILE_NOT_FOUND || s == ERROR_PATH_NOT_FOUND;
}
inline void require(LSTATUS s) {
    if (s != ERROR_SUCCESS) throw std::runtime_error("Jump List registry metadata unavailable");
}
inline std::optional<std::wstring> string_value(HKEY key, wchar_t const* name) {
    wchar_t b[128]{}; DWORD n = sizeof b, type{};
    auto s = RegQueryValueExW(key, name, nullptr, &type, reinterpret_cast<BYTE*>(b), &n);
    if (missing(s)) return {};
    require(s);
    if (type != REG_SZ || n < sizeof(wchar_t) || n % sizeof(wchar_t) ||
        b[n / sizeof(wchar_t) - 1] != 0) return {};
    std::wstring value(b, n / sizeof(wchar_t) - 1);
    if (value.find(L'\0') != value.npos) return {};
    return value;
}
inline bool marker(HKEY key, wchar_t const* name) {
    auto s = RegQueryValueExW(key, name, nullptr, nullptr, nullptr, nullptr);
    if (missing(s)) return false;
    require(s);
    return true; // malformed marker still excludes the ambiguous workspace
}
inline bool active_metadata(HKEY key) {
    return !marker(key, L"WorkspaceRetiredV1") &&
        !marker(key, L"WorkspaceRetirementPendingV1");
}
inline bool valid_generation(std::wstring_view s) noexcept {
    return s.size() == 32 && s.find_first_not_of(L"0123456789abcdef") == s.npos;
}
// A complete read is required. Never replace an existing list with a partial
// enumeration on access/IO failure. A genuinely absent key is an empty list.
inline Snapshot read_snapshot(std::wstring const& root, std::wstring const& language_key) {
    Snapshot value;
    auto lang = PRIMARYLANGID(GetUserDefaultUILanguage()) == LANG_CHINESE;
    workspace_reuse::Key language;
    auto s = RegOpenKeyExW(HKEY_CURRENT_USER, language_key.c_str(), 0, KEY_QUERY_VALUE, &language.handle);
    if (!missing(s)) {
        require(s);
        if (auto v = string_value(language.handle, L"UiLanguage"))
            lang = *v == L"zh" || v->starts_with(L"zh-");
    }
    value.chinese = lang;
    workspace_reuse::Key base;
    s = RegOpenKeyExW(HKEY_CURRENT_USER, root.c_str(), 0, KEY_QUERY_VALUE | KEY_ENUMERATE_SUB_KEYS, &base.handle);
    if (missing(s)) return value;
    require(s);
    if (active_metadata(base.handle) && workspace_entry_route::default_saved_metadata(base.handle))
        if (auto gen = workspace_entry_route::ensure_generation(root,true); gen && valid_generation(*gen) &&
            workspace_entry_route::eligible(base.handle,true) && workspace_entry_route::read_generation(base.handle)==gen)
            value.workspaces.push_back({L"default", lang ? L"默认工作区" : L"Default workspace", *gen});
    workspace_reuse::Key profiles;
    s = RegOpenKeyExW(base.handle, L"Profiles", 0, KEY_ENUMERATE_SUB_KEYS | KEY_QUERY_VALUE, &profiles.handle);
    if (missing(s)) return value;
    require(s);
    auto census = [&] {
        DWORD count{}; FILETIME changed{};
        require(RegQueryInfoKeyW(profiles.handle,nullptr,nullptr,nullptr,&count,nullptr,nullptr,
            nullptr,nullptr,nullptr,nullptr,&changed));
        return std::make_pair(count,(static_cast<uint64_t>(changed.dwHighDateTime)<<32)|changed.dwLowDateTime);
    };
    const auto before = census();
    for (DWORD i = 0;; ++i) {
        wchar_t b[256]{}; DWORD n = static_cast<DWORD>(std::size(b));
        s = RegEnumKeyExW(profiles.handle, i, b, &n, nullptr, nullptr, nullptr, nullptr);
        if (s == ERROR_NO_MORE_ITEMS) break;
        require(s);
        std::wstring id(b, n);
        if (id == L"default" || !workspace_name_ui::valid_syntax(id)) continue;
        workspace_reuse::Key item;
        // If the profile vanished during enumeration, retry a complete snapshot
        // next tick instead of publishing an accidentally skipped neighbor.
        require(RegOpenKeyExW(profiles.handle, id.c_str(), 0, KEY_QUERY_VALUE, &item.handle));
        if (!active_metadata(item.handle)) continue;
        auto name = string_value(item.handle, workspace_reuse::display);
        auto title = name && *name != L"default" && workspace_name_ui::valid_syntax(*name) ? *name : id;
        auto gen = workspace_entry_route::ensure_generation(root + L"\\Profiles\\" + id,false);
        if (gen && valid_generation(*gen) && workspace_entry_route::eligible(item.handle,false) &&
            workspace_entry_route::read_generation(item.handle)==gen)
            value.workspaces.push_back({std::move(id), std::move(title), *gen});
    }
    if (census()!=before) throw std::runtime_error("Workspace names changed during enumeration");
    std::sort(value.workspaces.begin(), value.workspaces.end(), [](auto const& a, auto const& b) {
        if (a.id == L"default" || b.id == L"default") return a.id == L"default" && b.id != L"default";
        return a.title != b.title ? a.title < b.title : a.id < b.id;
    });
    return value;
}
inline std::vector<std::wstring> workspace_argv(std::wstring const& id, std::wstring const& generation) {
    return {L"--profile", id, L"--workspace-entry", generation};
}
inline std::vector<jump_list::Entry> entries(Snapshot const& s) {
    std::vector<jump_list::Entry> result;
    for (auto const& w : s.workspaces) result.push_back({w.title, workspace_argv(w.id,w.generation)});
    return result; // no application-side recent-only or count cap
}
inline std::vector<jump_list::Entry> tasks(Snapshot const& s) {
    return {{s.chinese ? L"新建工作区" : L"New workspace", {L"--new-workspace"}},
            {s.chinese ? L"管理所有工作区" : L"Manage all workspaces", {L"--workspace-chooser"}}};
}
using Identity = std::pair<std::wstring,std::wstring>;
inline std::optional<Identity> removed_id(std::wstring const& args) {
    int count = 0;
    auto argv = CommandLineToArgvW((L"CloudSyncDesktop.exe " + args).c_str(), &count);
    if (!argv) return {};
    std::optional<Identity> id;
    if (count == 5 && std::wstring_view(argv[1]) == L"--profile" &&
        workspace_name_ui::valid_syntax(argv[2]) && std::wstring_view(argv[3]) == L"--workspace-entry" && valid_generation(argv[4]))
        id = Identity{argv[2],argv[4]};
    LocalFree(argv);
    // Store only exactly our own stable command identity, never arbitrary shell data.
    if (id && jump_list::detail::command_arguments(workspace_argv(id->first,id->second)) != args) return {};
    return id;
}
inline std::set<Identity> read_suppressed(std::wstring const& path) {
    workspace_reuse::Key key;
    auto s = RegOpenKeyExW(HKEY_CURRENT_USER, path.c_str(), 0, KEY_QUERY_VALUE, &key.handle);
    if (missing(s)) return {};
    require(s);
    std::set<Identity> result;
    for (DWORD i = 0;; ++i) {
        wchar_t b[256]{}; DWORD n = static_cast<DWORD>(std::size(b)), type{}, data{}, bytes=sizeof data;
        s = RegEnumValueW(key.handle, i, b, &n, nullptr, &type, reinterpret_cast<BYTE*>(&data), &bytes);
        if (s == ERROR_NO_MORE_ITEMS) break;
        if (s == ERROR_MORE_DATA) continue;
        require(s);
        std::wstring id(b, n);
        auto split = id.find(L'.');
        if (split != id.npos && workspace_name_ui::valid_syntax(std::wstring_view(id).substr(0,split)) &&
            valid_generation(std::wstring_view(id).substr(split+1))) {
            if (type != REG_DWORD || bytes != sizeof data || data != 1)
                throw std::runtime_error("Workspace removal preference is uncertain");
            result.emplace(id.substr(0,split),id.substr(split+1));
        }
    }
    return result;
}
inline void persist_suppressed(std::wstring const& path, std::set<Identity> const& ids) {
    if (ids.empty()) return;
    workspace_reuse::Key key;
    require(RegCreateKeyExW(HKEY_CURRENT_USER, path.c_str(), 0, nullptr, REG_OPTION_NON_VOLATILE,
        KEY_SET_VALUE, nullptr, &key.handle, nullptr));
    DWORD one=1;
    // Additive: never erase a user's earlier explicit removal. Reuse of an
    // ID after removal has a different generation and is not suppressed.
    for (auto const& id : ids) {
        auto name = id.first + L"." + id.second;
        require(RegSetValueExW(key.handle, name.c_str(), 0, REG_DWORD, reinterpret_cast<const BYTE*>(&one), sizeof one));
    }
    // New explicit removal only, not a hot path: persist before Shell CommitList
    // clears its own removed list, including process/system-crash boundary.
    require(RegFlushKey(key.handle));
}
inline std::wstring owner_name(std::wstring const& application_id = app_id) {
    HANDLE token{};
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return {};
    DWORD bytes = 0; GetTokenInformation(token, TokenUser, nullptr, 0, &bytes);
    std::vector<BYTE> buf(bytes);
    bool ok = bytes && GetTokenInformation(token, TokenUser, buf.data(), bytes, &bytes);
    CloseHandle(token);
    if (!ok) return {};
    LPWSTR sid{};
    if (!ConvertSidToStringSidW(reinterpret_cast<TOKEN_USER*>(buf.data())->User.Sid, &sid)) return {};
    std::wstring name = L"Global\\" + application_id + L".JumpListOwner.v1." + std::wstring(sid);
    LocalFree(sid);
    return name;
}
struct Handle {
    HANDLE h{};
    ~Handle() { if (h) CloseHandle(h); }
};
// Only the elected process publishes. All desktop processes may become the
// owner, so chooser-only startup, background profiles, and owner shutdown
// all converge without launching another helper. Short periodic metadata
// snapshots permit cross-process create/delete/rename; no UI callbacks or CLI.
class Lifecycle {
public:
    Lifecycle() = default;
    Lifecycle(Lifecycle const&) = delete;
    Lifecycle& operator=(Lifecycle const&) = delete;
    ~Lifecycle() { stop(); }
    void start(std::wstring root, std::wstring language_key, std::filesystem::path exe,
        std::wstring application_id = app_id, std::wstring suppression = suppression_key,
        std::function<void(jump_list::Result const&)> observe = {}) noexcept {
        if (worker_.joinable()) return;
        try {
            if (stop_event_.h) { CloseHandle(stop_event_.h); stop_event_.h=nullptr; }
            stop_event_.h = CreateEventW(nullptr, TRUE, FALSE, nullptr);
            if (!stop_event_.h) return;
            worker_ = std::thread([this, root = std::move(root), language_key = std::move(language_key),
                exe = std::move(exe), application_id = std::move(application_id),
                suppression = std::move(suppression), observe = std::move(observe)] {
                try { run(root, language_key, exe, application_id, suppression, observe); } catch (...) {}
            });
        } catch (...) {}
    }
    void stop() noexcept {
        if (stop_event_.h) SetEvent(stop_event_.h);
        if (worker_.joinable()) worker_.join();
    }
private:
    Handle stop_event_;
    std::thread worker_;
    bool wait_tick(DWORD milliseconds) noexcept {
        // STA must drain posted messages even though it owns no product windows.
        DWORD result = MsgWaitForMultipleObjectsEx(1, &stop_event_.h, milliseconds, QS_ALLINPUT, MWMO_INPUTAVAILABLE);
        if (result == WAIT_OBJECT_0 || result == WAIT_FAILED) return false;
        if (result == WAIT_OBJECT_0 + 1) {
            MSG msg{}; while (PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE)) {
                if (msg.message == WM_QUIT) return false;
                TranslateMessage(&msg); DispatchMessageW(&msg);
            }
        }
        return true;
    }
    void run(std::wstring const& root, std::wstring const& language_key, std::filesystem::path const& exe,
        std::wstring const& application_id, std::wstring const& suppression,
        std::function<void(jump_list::Result const&)> const& observe) {
        HRESULT apartment = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
        if (FAILED(apartment)) return;
        struct Uninitialize { ~Uninitialize() { CoUninitialize(); } } apartment_guard;
        auto name = owner_name(application_id);
        if (name.empty()) return;
        Handle owner{CreateMutexW(nullptr, FALSE, name.c_str())};
        if (!owner.h) return;
        bool elected = false;
        struct Release { HANDLE h; bool& owned; ~Release() { if (owned) ReleaseMutex(h); } } release{owner.h, elected};
        std::optional<Snapshot> previous;
        std::set<Identity> suppressed;
        bool have_suppression = false;
        auto retry_at = std::chrono::steady_clock::time_point{};
        do {
            if (!elected) {
                auto r = WaitForSingleObject(owner.h, 0);
                elected = r == WAIT_OBJECT_0 || r == WAIT_ABANDONED;
                if (!elected) continue;
            }
            try {
                if (!have_suppression) { suppressed = read_suppressed(suppression); have_suppression = true; }
                auto snapshot = read_snapshot(root, language_key);
                auto now = std::chrono::steady_clock::now();
                // A policy-disabled category still supports the always-visible
                // tasks. Retry periodically for OS preference/policy changes.
                if ((!previous || *previous != snapshot) && now >= retry_at) {
                    std::vector<std::wstring> excluded;
                    for (auto const& id : suppressed)
                        excluded.push_back(jump_list::detail::command_arguments(workspace_argv(id.first,id.second)));
                    auto result = jump_list::publish(application_id, exe,
                        snapshot.chinese ? L"工作区" : L"Workspaces", entries(snapshot), tasks(snapshot), excluded,
                        [&](std::vector<std::wstring> const& removed) -> HRESULT {
                            try {
                                auto updated = suppressed;
                                std::set<Identity> added;
                                for (auto const& args : removed)
                                    if (auto id = removed_id(args); id && updated.insert(*id).second) added.insert(*id);
                                persist_suppressed(suppression, added);
                                suppressed = std::move(updated);
                                return S_OK;
                            } catch (...) { return E_FAIL; } // AbortList preserves shell removal intent
                        });
                    if (result.committed && SUCCEEDED(result.category_hr)) {
                        previous = std::move(snapshot);
                        retry_at = {};
                    } else retry_at = now + std::chrono::seconds(30);
                    if (observe) observe(result);
                }
            } catch (...) {
                retry_at = std::chrono::steady_clock::now() + std::chrono::seconds(2);
            }
        } while (wait_tick(1200));
    }
};
} // namespace cloudsync::workspace_jump_list
