#pragma once
// Native startup/host dialogs for code that cannot obtain a live WinUI XamlRoot.
// The Common Controls 6 activation context is required for TaskDialogIndirect.
// No MessageBox or other legacy fallback: an unavailable confirmation is a rejection.
#include <windows.h>
#include <commctrl.h>

#if defined(_MSC_VER)
#pragma comment(linker, "/manifestdependency:\"type='win32' name='Microsoft.Windows.Common-Controls' version='6.0.0.0' processorArchitecture='*' publicKeyToken='6595b64144ccf1df' language='*'\"")
#endif

namespace modern_dialog {
enum class icon { information, warning, error, shield };

namespace detail {
inline PCWSTR icon_resource(icon kind) noexcept {
    switch (kind) {
    case icon::warning: return TD_WARNING_ICON;
    case icon::error: return TD_ERROR_ICON;
    case icon::shield: return TD_SHIELD_ICON;
    default: return TD_INFORMATION_ICON;
    }
}

inline HRESULT show(HWND owner, PCWSTR title, PCWSTR instruction, PCWSTR content,
                    icon kind, TASKDIALOG_COMMON_BUTTON_FLAGS buttons,
                    int default_button, int& pressed,
                    const TASKDIALOG_BUTTON* custom_buttons = nullptr, UINT custom_count = 0,
                    PFTASKDIALOGCALLBACK callback = nullptr) noexcept {
    pressed = IDCANCEL;
    // Resolve only through the system directory/manifest activation context.
    // Avoid a hard import so that unavailable native UI can fail gracefully.
    HMODULE module = LoadLibraryExW(L"comctl32.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!module) return HRESULT_FROM_WIN32(GetLastError());
    struct module_guard { HMODULE value; ~module_guard() { FreeLibrary(value); } } guard{module};
    using task_dialog_fn = HRESULT (WINAPI*)(const TASKDIALOGCONFIG*, int*, int*, BOOL*);
    auto task_dialog = reinterpret_cast<task_dialog_fn>(GetProcAddress(module, "TaskDialogIndirect"));
    if (!task_dialog) return HRESULT_FROM_WIN32(ERROR_PROC_NOT_FOUND);
    TASKDIALOGCONFIG config{};
    config.cbSize = sizeof(config);
    config.hwndParent = owner && IsWindow(owner) ? owner : nullptr;
    config.dwFlags = TDF_ALLOW_DIALOG_CANCELLATION | TDF_SIZE_TO_CONTENT;
    if (config.hwndParent) config.dwFlags |= TDF_POSITION_RELATIVE_TO_WINDOW;
    config.dwCommonButtons = buttons;
    config.pszWindowTitle = title;
    config.pszMainInstruction = instruction;
    config.pszContent = content;
    config.pszMainIcon = icon_resource(kind);
    config.nDefaultButton = default_button;
    if (custom_buttons && custom_count) {
        config.dwFlags |= TDF_USE_COMMAND_LINKS;
        config.cButtons = custom_count;
        config.pButtons = custom_buttons;
        config.pfCallback = callback;
    }
    return task_dialog(&config, &pressed, nullptr, nullptr);
}

inline void report_unavailable(HRESULT result) noexcept {
    // Do not emit potentially sensitive message content to diagnostics.
    if (FAILED(result)) OutputDebugStringW(L"CloudSync: native TaskDialog unavailable.\n");
}
inline constexpr int elevation_continue = 100;
inline HRESULT CALLBACK mark_elevation(HWND hwnd, UINT notification, WPARAM, LPARAM, LONG_PTR) noexcept {
    if (notification == TDN_CREATED)
        SendMessageW(hwnd, TDM_SET_BUTTON_ELEVATION_REQUIRED_STATE, elevation_continue, TRUE);
    return S_OK;
}
} // namespace detail

inline HRESULT alert(HWND owner, PCWSTR title, PCWSTR instruction, PCWSTR content,
                     icon kind = icon::information) noexcept {
    int pressed{};
    const HRESULT result = detail::show(owner, title, instruction, content, kind,
        TDCBF_OK_BUTTON, IDOK, pressed);
    detail::report_unavailable(result);
    return result;
}

inline bool confirm(HWND owner, PCWSTR title, PCWSTR instruction, PCWSTR content,
                    icon kind = icon::warning) noexcept {
    int pressed{};
    const HRESULT result = detail::show(owner, title, instruction, content, kind,
        TDCBF_YES_BUTTON | TDCBF_NO_BUTTON, IDNO, pressed);
    detail::report_unavailable(result);
    return SUCCEEDED(result) && pressed == IDYES;
}
// This is explanation and consent only, never elevation itself. Both choices
// are native command links with optional descriptive second lines. Only an
// explicit positive choice permits the caller to request Windows UAC.
// Make repair the first/default command link intentionally; the ordinary
// confirm() still defaults to No, and Windows UAC remains a separate prompt.
inline bool confirm_elevation(HWND owner, PCWSTR title, PCWSTR instruction,
                              PCWSTR content, PCWSTR continue_label,
                              PCWSTR cancel_label) noexcept {
    const TASKDIALOG_BUTTON choices[] = {
        {detail::elevation_continue, continue_label},
        {IDCANCEL, cancel_label},
    };
    int pressed{};
    const HRESULT result = detail::show(owner, title, instruction, content, icon::shield,
        0, detail::elevation_continue, pressed, choices, 2, detail::mark_elevation);
    detail::report_unavailable(result);
    return SUCCEEDED(result) && pressed == detail::elevation_continue;
}
} // namespace modern_dialog
