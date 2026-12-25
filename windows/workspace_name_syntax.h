#pragma once
#include <string_view>
namespace workspace_name_ui {
// Same grammar as the old Open Workspace action; no registry read.
constexpr bool valid_syntax(std::wstring_view id) noexcept {
    if(id.empty()||id.size()>64)return false;
    for(wchar_t c:id)if(!((c>=L'a'&&c<=L'z')||(c>=L'0'&&c<=L'9')||c==L'-'))return false;
    return true;
}
}
