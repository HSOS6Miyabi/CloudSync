#pragma once
#include "provider_recycle_capability_view_r2.h"
#include <string>
// Detached WinUI helper, intended include after existing ui_language/text helpers.
// Read-only capability summary only: no config reads, no buttons or new capability publication.
inline winrt::Microsoft::UI::Xaml::Controls::StackPanel provider_recycle_readonly_row(
    provider_recycle::Scope scope,const provider_recycle::ActiveEvidence& evidence){
    using namespace winrt::Microsoft::UI::Xaml;
    using namespace winrt::Microsoft::UI::Xaml::Controls;
    using namespace provider_recycle;
    StackPanel row;row.Spacing(6);
    auto add=[&](std::wstring_view title,Copy c,const wchar_t* id){
        TextBlock b;std::wstring value(title);value+=ui::chinese()?L"：":L": ";value+=ui::chinese()?c.zh:c.en;
        b.Text(winrt::hstring(value));b.TextWrapping(TextWrapping::Wrap);Automation::AutomationProperties::SetAutomationId(b,id);row.Children().Append(b);
    };
    add(ui::chinese()?L"本地回收":L"Local recycle",direction_copy(scope,Direction::local,evidence),L"ProviderRecycleLocal");
    add(ui::chinese()?L"对端回收":L"Other-side recycle",direction_copy(scope,Direction::remote,evidence),L"ProviderRecycleOtherSide");
    add(ui::chinese()?L"双向原对象恢复":L"Two-way original restore",restore_copy(scope,evidence),L"ProviderRecycleOriginalRestore");
    return row;
}
inline winrt::Microsoft::UI::Xaml::Controls::StackPanel provider_recycle_readonly_row_for_mode(
    int workspace_mode,provider_recycle::Storage storage,const provider_recycle::ActiveEvidence& evidence){
    return provider_recycle_readonly_row(provider_recycle::scope_for_workspace_mode(workspace_mode,storage),evidence);
}
