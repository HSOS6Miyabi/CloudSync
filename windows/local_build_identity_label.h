#pragma once
#include <string_view>
namespace local_build_identity {
// Local build identity only; it is not a SemVer, update ordering, or trust proof.
constexpr bool valid(std::wstring_view s) noexcept {
    if(!s.starts_with(L"alpha-"))return false;
    s.remove_prefix(6);
    auto dash=s.find(L'-');
    if(dash==std::wstring_view::npos||dash==0||dash>6||s[0]<L'1'||s[0]>L'9')return false;
    for(auto c:s.substr(0,dash))if(c<L'0'||c>L'9')return false;
    s.remove_prefix(dash+1);
    if(s.size()!=12)return false;
    for(auto c:s)if(!((c>=L'0'&&c<=L'9')||(c>=L'A'&&c<=L'F')))return false;
    return true;
}
constexpr std::wstring_view displayable(std::wstring_view s) noexcept {
    return valid(s)?s:std::wstring_view{};
}
}
