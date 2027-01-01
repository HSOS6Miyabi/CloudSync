#include <windows.h>
#include <objbase.h>
#include <winrt/Windows.Foundation.h>
#include "../windows/desktop_notifications.h"

#include <cstdio>
#include <iostream>

namespace {
constexpr wchar_t host_class[] = L"CloudSync.NotificationHost";

struct Host {
    HWND window = CreateWindowExW(0, host_class, L"", WS_POPUP, 0, 0, 0, 0,
                                  nullptr, nullptr, GetModuleHandleW(nullptr), nullptr);
    LPARAM token;
    std::wstring key;

    explicit Host(LPARAM value) : token(value) {
        wchar_t hex[17]{};
        swprintf_s(hex, L"%016llx", static_cast<unsigned long long>(token));
        key = hex;
        if (window && !SetPropW(window, cs_notice::owner_property, reinterpret_cast<HANDLE>(token)))
            close();
    }

    void close() {
        if (window) {
            RemovePropW(window, cs_notice::owner_property);
            RemovePropW(window, cs_notice::decision_property);
            RemovePropW(window, cs_notice::conflict_property);
            RemovePropW(window, cs_notice::verify_property);
            RemovePropW(window, cs_notice::pressure_property);
            DestroyWindow(window);
            window = nullptr;
        }
    }

    ~Host() { close(); }
};

// The child only dispatches. Once it exits, every PostMessage has completed
// and we can inspect the parent's queue without guessing a delivery delay.
// An expired route must arrive without its token: the receiver then only opens
// the review surface and never applies the old action.
bool check(std::wstring const& argument, Host const* target = nullptr,
           cs_notice::Action action = cs_notice::Action::activity, std::wstring selection = {},
           bool expired = false) {
    wchar_t path[32768]{};
    DWORD length = GetModuleFileNameW(nullptr, path, 32768);
    if (!length || length >= 32768) return false;
    std::wstring command = std::wstring(L"\"") + path + L"\" --dispatch " + argument;
    if(!selection.empty())command+=L" "+selection;
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION child{};
    if (!CreateProcessW(path, command.data(), nullptr, nullptr, FALSE, 0, nullptr, nullptr,
                        &startup, &child)) return false;
    CloseHandle(child.hThread);
    DWORD code = 1;
    if (WaitForSingleObject(child.hProcess, 10000) == WAIT_OBJECT_0) {
        GetExitCodeProcess(child.hProcess, &code);
    } else {
        TerminateProcess(child.hProcess, 1);
        WaitForSingleObject(child.hProcess, 2000);
    }
    CloseHandle(child.hProcess);
    if (code != 0) { std::wcerr << L"dispatch child failed for " << argument << L" code=" << code << L"\n"; return false; }

    MSG msg{};
    auto next = [&] {
        return PeekMessageW(&msg, nullptr, cs_notice::action_message,
                            cs_notice::action_message, PM_REMOVE);
    };
    if (!target) { const bool empty=!next(); if(!empty)std::wcerr<<L"unexpected action for "<<argument<<L"\n"; return empty; }
    const bool delivered=next();
    const LPARAM token=expired?0:target->token;
    const bool matches=delivered&&msg.hwnd==target->window&&msg.wParam==static_cast<WPARAM>(action)&&msg.lParam==token;
    const bool unique=matches&&!next();
    if(!unique)std::wcerr<<L"route mismatch for "<<argument<<L" delivered="<<delivered<<L" hwnd="<<(delivered&&msg.hwnd==target->window)<<L" action="<<(delivered&&msg.wParam==static_cast<WPARAM>(action))<<L" token="<<(delivered&&msg.lParam==token)<<L"\n";
    return unique;
}

bool check_expired(std::wstring const& argument, Host const& owner, cs_notice::Action action,
                   std::wstring selection = {}) {
    return check(argument, &owner, action, std::move(selection), true);
}
} // namespace

int wmain(int argc, wchar_t** argv) {
    using cs_notice::is_activation_launch;
    std::wstring flag(cs_notice::activation_switch);
    if (!is_activation_launch({flag}) || !is_activation_launch({flag,L"-Embedding"}) ||
        is_activation_launch({}) || is_activation_launch({L"-Embedding",flag}) ||
        is_activation_launch({flag+L"path"}) || is_activation_launch({flag,L"--profile"}) ||
        is_activation_launch({flag,L"-Embedding",L"extra"})) return 1;
    if ((argc==3||argc==4) && std::wstring(argv[1]) == L"--dispatch") {
        cs_notice::dispatch(argv[2],argc==4?argv[3]:L"");
        return 0;
    }

    WNDCLASSW wc{};
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(nullptr);
    wc.lpszClassName = host_class;
    GUID id{};
    if (!RegisterClassW(&wc) || FAILED(CoCreateGuid(&id))) {
        std::cerr << "notification_routing: test setup failed\n";
        return 1;
    }

    // Same low 32 bits expose accidental truncation during routing.
    LPARAM token{};
    static_assert(sizeof(token) == sizeof(id.Data4));
    std::memcpy(&token, id.Data4, sizeof(token));
    Host first(token | 1);
    Host second(first.token ^ (LPARAM{1} << 40));
    if (!first.window || !second.window) {
        std::cerr << "notification_routing: could not create hidden hosts\n";
        return 1;
    }
    if (!check(first.key + L".activity", &first, cs_notice::Action::activity) ||
        !check(second.key + L".folder", &second, cs_notice::Action::folder)) {
        std::cerr << "notification_routing: missing, duplicate or misdirected action\n";
        return 1;
    }
    if (!check(first.key + L".delete")) {
        std::cerr << "notification_routing: invalid action check failed\n";
        return 1;
    }
    using cs_notice::Action;
    if(!check_expired(first.key+L".resolve",first,Action::conflict_details)||
       !check_expired(first.key+L".resolve",first,Action::keep_local,L"local")||
       !check_expired(first.key+L".remove",first,Action::remove)||
       !check_expired(first.key+L".restore",first,Action::restore))return 1;
    if(!SetPropW(first.window,cs_notice::decision_property,reinterpret_cast<HANDLE>(first.token))||
       !SetPropW(first.window,cs_notice::conflict_property,reinterpret_cast<HANDLE>(first.token))||
       !SetPropW(second.window,cs_notice::decision_property,reinterpret_cast<HANDLE>(second.token)))return 1;
    if(!check(first.key+L".remove",&first,Action::remove)||
       !check(first.key+L".resolve",&first,Action::keep_latest,L"latest")||
       !check(first.key+L".resolve",&first,Action::keep_local,L"local")||
       !check(first.key+L".resolve",&first,Action::keep_remote,L"remote")||
       !check(first.key+L".resolve",&first,Action::keep_both,L"both")||
       !check(first.key+L".conflict",&first,Action::conflict_details,L"remote")||
       !check(first.key+L".resolve",&first,Action::conflict_details,L"unknown")||
       !check(second.key+L".restore",&second,Action::restore)||
       !check(second.key+L".review",&second,Action::review)||
       !check(first.key+L".review",&first,Action::review)||
       !check_expired(second.key+L".resolve",second,Action::conflict_details))return 1;
    RemovePropW(first.window,cs_notice::conflict_property);
    if(!check_expired(first.key+L".resolve",first,Action::keep_remote,L"remote"))return 1;
    if(!SetPropW(first.window,cs_notice::verify_property,reinterpret_cast<HANDLE>(first.token))||
       !SetPropW(second.window,cs_notice::verify_property,reinterpret_cast<HANDLE>(second.token)))return 1;
    if(!check(first.key+L".verify",&first,Action::verify)||
       !check(first.key+L".retry",&first,Action::retry)||
       !check(first.key+L".repair",&first,Action::repair)||
       !check(first.key+L".details",&first,Action::details)||
       !check(second.key+L".verify",&second,Action::verify)||
       !check(second.key+L".retry",&second,Action::retry)||
       !check(second.key+L".details",&second,Action::details))return 1;
    RemovePropW(first.window,cs_notice::verify_property);
    if(!check_expired(first.key+L".verify",first,Action::verify)||!check_expired(first.key+L".retry",first,Action::retry)||
       !check_expired(first.key+L".repair",first,Action::repair)||!check_expired(first.key+L".details",first,Action::details)||
       !check(second.key+L".verify",&second,Action::verify))return 1;
    if(!SetPropW(first.window,cs_notice::pressure_property,reinterpret_cast<HANDLE>(first.token))||
       !check(first.key+L".lower",&first,Action::lower_limits)||
       !check(first.key+L".limits",&first,Action::parallel_settings))return 1;
    RemovePropW(first.window,cs_notice::pressure_property);
    if(!check_expired(first.key+L".lower",first,Action::lower_limits)||
       !check_expired(first.key+L".limits",first,Action::parallel_settings))return 1;
    // A user can reuse a retired display name. Even a host with the exact
    // old window caption must never receive the old notification's action.
    constexpr wchar_t reused[] = L"CloudSync synthetic-reused-display-name";
    if (!SetWindowTextW(first.window, reused)) return 1;
    first.close();
    Host replacement(first.token ^ (LPARAM{1} << 41));
    if (!replacement.window || !SetWindowTextW(replacement.window, reused) ||
        !check(first.key + L".activity") ||
        !check(replacement.key + L".folder", &replacement, cs_notice::Action::folder)) {
        std::cerr << "notification_routing: replacement confused with retired host\n";
        return 1;
    }
    if (!check(first.key + L".folder") ||
        !check(second.key + L".activity", &second, cs_notice::Action::activity)) {
        std::cerr << "notification_routing: stale target or surviving host check failed\n";
        return 1;
    }
    return 0;
}
