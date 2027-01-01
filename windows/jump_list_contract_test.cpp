#include "jump_list.h"
#include <shellapi.h>
#include <iostream>
#include <stdexcept>

using namespace cloudsync::jump_list;

static void need(bool ok, char const* message) {
    if (!ok) throw std::runtime_error(message);
}

int wmain(int argc, wchar_t** argv) {
    // Synthetic handlers are deliberately inert; selecting a link never
    // starts a real CloudSync workspace or modifies its configuration.
    if (argc > 1 && std::wstring_view(argv[1]) == L"--fixture-entry") return 0;
    if (argc > 1 && std::wstring_view(argv[1]) == L"--fixture-manager") return 0;
    HRESULT initialized = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
    if (FAILED(initialized)) return 2;
    struct ComScope { ~ComScope() { CoUninitialize(); } } com_scope;

    try {
        std::vector<wchar_t> path(32768);
        auto n = GetModuleFileNameW(nullptr, path.data(), static_cast<DWORD>(path.size()));
        need(n != 0 && n < path.size(), "own executable");
        std::filesystem::path exe(std::wstring(path.data(), n));
        std::wstring id = L"CloudSync.JumpList.IsolatedTest." + std::to_wstring(GetCurrentProcessId())
            + L"." + std::to_wstring(GetTickCount64());
        auto interesting = std::vector<std::wstring>{L"--fixture-entry", L"id with spaces\\", L"\u5de5\u4f5c\u533a\"quoted"};
        auto arguments = detail::command_arguments(interesting);
        auto full = process_runner::quote_windows_arg(exe.native()) + L" " + arguments;
        int parsed_count = 0;
        auto parsed = CommandLineToArgvW(full.c_str(), &parsed_count);
        need(parsed != nullptr, "parse argument command");
        bool equal = parsed_count == static_cast<int>(interesting.size() + 1);
        for (int i = 1; equal && i < parsed_count; ++i) equal = interesting[i - 1] == parsed[i];
        LocalFree(parsed);
        need(equal, "exact argv roundtrip");

        detail::ComPtr<IShellLinkW> link;
        Entry sample{L"@literal workspace", interesting};
        HRESULT hr = detail::make_shell_link(id, exe, sample, link);
        need(SUCCEEDED(hr), "construct real IShellLinkW");
        detail::ComPtr<IPropertyStore> properties;
        need(SUCCEEDED(link.As(&properties)), "property store");
        PROPVARIANT v{};
        hr = properties->GetValue(PKEY_Title, &v);
        bool title_ok = SUCCEEDED(hr) && v.vt == VT_LPWSTR && v.pwszVal
            && std::wstring_view(v.pwszVal) == L" @literal workspace";
        PropVariantClear(&v);
        need(title_ok, "literal title property");
        hr = properties->GetValue(PKEY_AppUserModel_ID, &v);
        bool identity_ok = SUCCEEDED(hr) && v.vt == VT_LPWSTR && v.pwszVal && id == v.pwszVal;
        PropVariantClear(&v);
        need(identity_ok, "link AppUserModel ID property");

        auto invalid = publish(id, exe, L"Workspaces", {{L"invalid", {}}}, {});
        need(invalid.hr == E_INVALIDARG && !invalid.committed, "empty argv rejected");
        invalid = publish(id, exe, L"Workspaces", {sample, sample}, {});
        need(invalid.hr == E_INVALIDARG && !invalid.committed, "duplicate argv rejected");
        invalid = publish(id, exe, L"Workspaces", {{L"nul", {std::wstring(L"x\0y", 3)}}}, {});
        need(invalid.hr == E_INVALIDARG && !invalid.committed, "embedded NUL rejected");

        // Unique AppID means the only shell state changed is this test's list.
        // Persisted removal is represented by a deliberately suppressed ID.
        std::vector<Entry> workspaces;
        for (int i = 0; i < 32; ++i)
            workspaces.push_back({L"Workspace " + std::to_wstring(i),
                {L"--fixture-entry", std::to_wstring(i)}});
        std::vector<Entry> tasks{{L"Manage workspaces", {L"--fixture-manager"}}};
        auto suppressed = detail::command_arguments(workspaces[7].arguments);
        bool persisted = false;
        auto held = publish(id, exe, L"All workspaces", workspaces, tasks, {suppressed},
            [](auto const&) { return E_FAIL; });
        need(!held.committed && held.hr == E_FAIL && held.stage == Stage::persist_removed,
            "durable suppression failure aborts before commit");
        auto result = publish(id, exe, L"All workspaces", workspaces, tasks, {suppressed},
            [&](auto const& removals) {
                persisted = removals.size() == 1 && removals.front() == suppressed;
                return persisted ? S_OK : E_FAIL;
            });
        need(persisted, "durable removal callback called before commit");
        std::wcout << L"AppID=" << id << L"\n";
        std::cout << "publish_hr=0x" << std::hex << static_cast<unsigned long>(result.hr)
            << " category_hr=0x" << static_cast<unsigned long>(result.category_hr)
            << std::dec << " stage=" << static_cast<int>(result.stage)
            << " slots=" << result.shell_min_slots << " submitted=" << result.workspace_count
            << " removed=" << result.removed_count << " tasks=" << result.task_count
            << " committed=" << result.committed << "\n";

        // Clean up only the exact synthetic AppID, never the product's list.
        detail::ComPtr<ICustomDestinationList> cleanup;
        hr = CoCreateInstance(CLSID_DestinationList, nullptr, CLSCTX_INPROC_SERVER,
            IID_PPV_ARGS(cleanup.GetAddressOf()));
        if (SUCCEEDED(hr)) hr = cleanup->DeleteList(id.c_str());
        std::cout << "synthetic_cleanup_hr=0x" << std::hex << static_cast<unsigned long>(hr) << "\n";
        need(SUCCEEDED(hr), "synthetic cleanup");
        need(result.committed && result.task_count == 1 && result.removed_count == 1,
            "actual COM list commit and suppressed identity");
        need(result.workspace_count == 31 || (result.category_hr == E_ACCESSDENIED && result.workspace_count == 0),
            "all unsuppressed entries passed to shell or explicit policy hold");
        std::cout << "PASS exact argv, title, AppID, validation, native COM list commit, cleanup\n";
        return 0;
    } catch (std::exception const& error) {
        std::cerr << "FAIL " << error.what() << "\n";
        return 1;
    }
}
