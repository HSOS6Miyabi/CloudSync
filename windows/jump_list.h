#pragma once
// Native desktop Jump List transport. The caller supplies the authoritative
// workspace registry snapshot and stable command arguments (not display names).
// This module neither opens a workspace nor changes its synchronization state.
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <shobjidl.h>
#include <propkey.h>
#include <propidl.h>

#include <filesystem>
#include <functional>
#include <set>
#include <string>
#include <string_view>
#include <vector>
#include "process_runner.h"

#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "uuid.lib")

namespace cloudsync::jump_list {

struct Entry {
    std::wstring title;
    std::vector<std::wstring> arguments; // argv, no executable and no shell interpolation
    int icon_index = 0; // index/resource identifier in the desktop executable
};

enum class Stage {
    validate, create_destination_list, set_app_id, begin_list, removed_destinations, persist_removed,
    build_workspaces, append_category, build_tasks, add_tasks, commit, done
};

struct Result {
    HRESULT hr = E_UNEXPECTED;
    HRESULT category_hr = S_OK; // E_ACCESSDENIED: OS disallows destinations; tasks may still commit
    Stage stage = Stage::validate;
    UINT shell_min_slots = 0;
    size_t workspace_count = 0; // submitted to Shell, NOT number visually visible
    size_t removed_count = 0;
    size_t task_count = 0;
    bool committed = false;
    // BeginList's removed list is cleared by CommitList. Return the union so
    // the caller can retain the user's explicit removal across future refreshes.
    std::vector<std::wstring> removed_arguments;
};

namespace detail {
// Keep this tiny native COM owner independent of WRL and C++/WinRT. The
// desktop translation unit imports winrt namespaces; pulling WRL headers
// into that scope creates ambiguous Microsoft/Windows namespace references.
// The publisher needs only noncopyable local owners and QueryInterface.
template<class Interface>
class ComPtr {
public:
    ComPtr() noexcept = default;
    ComPtr(ComPtr const&) = delete;
    ComPtr& operator=(ComPtr const&) = delete;
    ~ComPtr() { reset(); }
    Interface* Get() const noexcept { return pointer_; }
    Interface* operator->() const noexcept { return pointer_; }
    Interface** GetAddressOf() noexcept { return &pointer_; }
    Interface** ReleaseAndGetAddressOf() noexcept {
        reset();
        return &pointer_;
    }
    template<class Other>
    HRESULT As(ComPtr<Other>* output) const noexcept {
        if (!pointer_ || !output) return E_POINTER;
        return pointer_->QueryInterface(__uuidof(Other),
            reinterpret_cast<void**>(output->ReleaseAndGetAddressOf()));
    }
private:
    void reset() noexcept {
        auto* old = pointer_;
        pointer_ = nullptr;
        if (old) old->Release();
    }
    Interface* pointer_ = nullptr;
};

inline bool has_nul(std::wstring_view text) noexcept {
    return text.find(L'\0') != std::wstring_view::npos;
}

inline std::wstring command_arguments(std::vector<std::wstring> const& argv) {
    std::wstring out;
    for (auto const& arg : argv) {
        if (!out.empty()) out.push_back(L' ');
        out.append(process_runner::quote_windows_arg(arg));
    }
    return out;
}

inline HRESULT validate_entries(std::vector<Entry> const& entries) {
    std::set<std::wstring> unique;
    for (auto const& entry : entries) {
        if (entry.title.empty() || has_nul(entry.title) || entry.arguments.empty())
            return E_INVALIDARG;
        for (auto const& arg : entry.arguments)
            if (has_nul(arg)) return E_INVALIDARG;
        auto args = command_arguments(entry.arguments);
        if (args.empty() || !unique.insert(args).second) return E_INVALIDARG;
    }
    return S_OK;
}

inline HRESULT new_collection(ComPtr<IObjectCollection>& collection) noexcept {
    return CoCreateInstance(CLSID_EnumerableObjectCollection, nullptr,
        CLSCTX_INPROC_SERVER, IID_PPV_ARGS(collection.ReleaseAndGetAddressOf()));
}

inline HRESULT set_string(IPropertyStore* properties, REFPROPERTYKEY key,
                          std::wstring const& value) noexcept {
    // SetValue copies its argument synchronously. Borrow this string only for
    // the call (do not PropVariantClear this borrowed PROPVARIANT).
    PROPVARIANT p{};
    p.vt = VT_LPWSTR;
    p.pwszVal = const_cast<wchar_t*>(value.c_str());
    return properties->SetValue(key, p);
}

inline HRESULT make_shell_link(std::wstring const& application_id,
                               std::filesystem::path const& executable,
                               Entry const& entry,
                               ComPtr<IShellLinkW>& link) {
    HRESULT hr = CoCreateInstance(CLSID_ShellLink, nullptr, CLSCTX_INPROC_SERVER,
        IID_PPV_ARGS(link.ReleaseAndGetAddressOf()));
    if (FAILED(hr)) return hr;
    auto args = command_arguments(entry.arguments);
    if (FAILED(hr = link->SetPath(executable.c_str()))) return hr;
    if (FAILED(hr = link->SetArguments(args.c_str()))) return hr;
    auto working_directory = executable.parent_path();
    if (FAILED(hr = link->SetWorkingDirectory(working_directory.c_str()))) return hr;
    if (FAILED(hr = link->SetIconLocation(executable.c_str(), entry.icon_index))) return hr;
    ComPtr<IPropertyStore> props;
    if (FAILED(hr = link.As(&props))) return hr;
    // PKEY_Title also supports indirect resource strings. Workspace names are
    // literal, so a leading '@' must not turn a user name into a resource URI.
    auto title = entry.title;
    if (title.front() == L'@') title.insert(title.begin(), L' ');
    if (FAILED(hr = set_string(props.Get(), PKEY_Title, title))) return hr;
    if (FAILED(hr = set_string(props.Get(), PKEY_AppUserModel_ID, application_id))) return hr;
    if (FAILED(hr = props->Commit())) return hr;

    // The shell can silently truncate long argument strings. Check the
    // property store (GetArguments with a fixed buffer is not sufficient)
    // before ever publishing a link that could select the wrong workspace.
    PROPVARIANT stored{};
    hr = props->GetValue(PKEY_Link_Arguments, &stored);
    if (SUCCEEDED(hr) && (stored.vt != VT_LPWSTR || !stored.pwszVal
        || args != stored.pwszVal)) hr = E_INVALIDARG;
    PropVariantClear(&stored);
    return hr;
}

inline HRESULT get_removed_arguments(IObjectArray* removed, std::set<std::wstring>& args) {
    UINT count = 0;
    HRESULT hr = removed->GetCount(&count);
    if (FAILED(hr)) return hr;
    for (UINT i = 0; i < count; ++i) {
        ComPtr<IUnknown> item;
        if (FAILED(hr = removed->GetAt(i, IID_PPV_ARGS(item.GetAddressOf())))) return hr;
        ComPtr<IShellLinkW> link;
        // Legacy ShellItem destinations cannot be identical to one of our
        // argument-bearing links; never resolve or open them.
        hr = item.As(&link);
        if (hr == E_NOINTERFACE) continue;
        if (FAILED(hr)) return hr;
        ComPtr<IPropertyStore> props;
        if (FAILED(hr = link.As(&props))) return hr;
        PROPVARIANT stored{};
        hr = props->GetValue(PKEY_Link_Arguments, &stored);
        if (SUCCEEDED(hr)) {
            if (stored.vt == VT_LPWSTR && stored.pwszVal) args.insert(stored.pwszVal);
            else if (stored.vt != VT_EMPTY) hr = E_UNEXPECTED;
        }
        PropVariantClear(&stored);
        if (FAILED(hr)) return hr;
    }
    return S_OK;
}

struct Transaction {
    ICustomDestinationList* list;
    bool active = true;
    ~Transaction() { if (active) list->AbortList(); }
};

} // namespace detail

// Invoke on a single serialized background STA thread with COM initialized.
// No UI or registry locks should be held. AppUserModelID must be the same
// explicit identity used for the process/taskbar button/installed shortcut.
// All supplied destinations are submitted in caller-supplied order; Shell
// applies its own visible limit, so no claim is made that all can be shown.
// An always-available workspace manager task is the overflow entry point.
[[nodiscard]] inline Result publish(
    std::wstring const& app_user_model_id,
    std::filesystem::path const& executable,
    std::wstring const& category_title,
    std::vector<Entry> const& workspaces,
    std::vector<Entry> const& tasks,
    std::vector<std::wstring> const& previously_removed_arguments = {},
    std::function<HRESULT(std::vector<std::wstring> const&)> const& persist_removed_before_commit = {}) {
    using namespace detail;
    Result result{};
    if (app_user_model_id.empty() || app_user_model_id.size() > 128 ||
        has_nul(app_user_model_id) || executable.empty() || !executable.is_absolute() ||
        has_nul(executable.native()) || category_title.empty() || has_nul(category_title)) {
        result.hr = E_INVALIDARG;
        return result;
    }
    result.hr = validate_entries(workspaces);
    if (FAILED(result.hr)) return result;
    result.hr = validate_entries(tasks);
    if (FAILED(result.hr)) return result;

    result.stage = Stage::create_destination_list;
    ComPtr<ICustomDestinationList> list;
    result.hr = CoCreateInstance(CLSID_DestinationList, nullptr, CLSCTX_INPROC_SERVER,
        IID_PPV_ARGS(list.GetAddressOf()));
    if (FAILED(result.hr)) return result;
    result.stage = Stage::set_app_id;
    result.hr = list->SetAppID(app_user_model_id.c_str());
    if (FAILED(result.hr)) return result;
    result.stage = Stage::begin_list;
    ComPtr<IObjectArray> removed;
    result.hr = list->BeginList(&result.shell_min_slots, IID_PPV_ARGS(removed.GetAddressOf()));
    if (FAILED(result.hr)) return result;
    Transaction transaction{list.Get()};

    result.stage = Stage::removed_destinations;
    std::set<std::wstring> suppressed(previously_removed_arguments.begin(),
        previously_removed_arguments.end());
    result.hr = get_removed_arguments(removed.Get(), suppressed);
    if (FAILED(result.hr)) return result;
    result.removed_arguments.assign(suppressed.begin(), suppressed.end());
    // CommitList acknowledges the OS removal list. Persist removal identities
    // first so an interruption between commit and the next refresh cannot
    // immediately re-add a destination the user removed. Failure aborts the
    // transaction; the existing Shell list and its removal information remain.
    if (persist_removed_before_commit) {
        result.stage = Stage::persist_removed;
        result.hr = persist_removed_before_commit(result.removed_arguments);
        if (FAILED(result.hr)) return result;
    }

    result.stage = Stage::build_workspaces;
    ComPtr<IObjectCollection> destinations;
    result.hr = new_collection(destinations);
    if (FAILED(result.hr)) return result;
    for (auto const& entry : workspaces) {
        if (suppressed.contains(command_arguments(entry.arguments))) {
            ++result.removed_count;
            continue;
        }
        ComPtr<IShellLinkW> link;
        result.hr = make_shell_link(app_user_model_id, executable, entry, link);
        if (FAILED(result.hr)) return result;
        result.hr = destinations->AddObject(link.Get());
        if (FAILED(result.hr)) return result;
        ++result.workspace_count;
    }
    if (result.workspace_count != 0) {
        result.stage = Stage::append_category;
        ComPtr<IObjectArray> array;
        result.hr = destinations.As(&array);
        if (FAILED(result.hr)) return result;
        result.category_hr = result.hr = list->AppendCategory(category_title.c_str(), array.Get());
        // Privacy policy disables destinations but permits user tasks. Only
        // this documented failure can fall back, without pretending the
        // workspace category was successfully published.
        if (FAILED(result.hr) && result.hr != E_ACCESSDENIED) return result;
        if (FAILED(result.hr)) result.workspace_count = 0;
    }

    result.stage = Stage::build_tasks;
    ComPtr<IObjectCollection> task_collection;
    result.hr = new_collection(task_collection);
    if (FAILED(result.hr)) return result;
    for (auto const& entry : tasks) {
        ComPtr<IShellLinkW> link;
        result.hr = make_shell_link(app_user_model_id, executable, entry, link);
        if (FAILED(result.hr)) return result;
        result.hr = task_collection->AddObject(link.Get());
        if (FAILED(result.hr)) return result;
        ++result.task_count;
    }
    if (result.task_count != 0) {
        result.stage = Stage::add_tasks;
        ComPtr<IObjectArray> array;
        result.hr = task_collection.As(&array);
        if (FAILED(result.hr)) return result;
        result.hr = list->AddUserTasks(array.Get());
        if (FAILED(result.hr)) return result;
    }

    result.stage = Stage::commit;
    result.hr = list->CommitList();
    if (FAILED(result.hr)) return result;
    transaction.active = false;
    result.committed = true;
    result.stage = Stage::done;
    return result;
}

} // namespace cloudsync::jump_list
