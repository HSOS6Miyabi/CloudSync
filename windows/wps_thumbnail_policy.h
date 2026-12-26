#pragma once
#include <string>
#include <utility>
// Desktop includes older WPS helpers inside its anonymous namespace.
// A separate global namespace avoids making their existing cloudsync ambiguous.
namespace cloudsync_desktop_thumbnail_policy {
inline constexpr wchar_t desktop_default[]=L"local_first";
// Mirror SDK aliases and Unicode whitespace. When neither explicit option
// exists, the Desktop media child defaults to local_first.
// The running child policy report is authoritative.
struct WpsPolicyAlias{const wchar_t* value;const wchar_t* canonical;};
inline constexpr WpsPolicyAlias wps_policy_aliases[]={
    {L"local",L"local"},{L"local_only",L"local"},
    {L"cloud",L"cloud_first"},{L"cloud_first",L"cloud_first"},
    {L"prefer_cloud",L"cloud_first"},{L"cloud_preferred",L"cloud_first"},
    {L"local_first",L"local_first"},{L"prefer_local",L"local_first"},{L"local_preferred",L"local_first"}
};
inline constexpr WpsPolicyAlias wps_preferred_aliases[]={
    {L"true",L"cloud_first"},{L"1",L"cloud_first"},{L"yes",L"cloud_first"},{L"on",L"cloud_first"},
    {L"false",L"local"},{L"0",L"local"},{L"no",L"local"},{L"off",L"local"}
};
inline bool wps_policy_space(wchar_t c){
    return (c>=0x0009&&c<=0x000d)||c==0x0020||c==0x0085||c==0x00a0||c==0x1680||
           (c>=0x2000&&c<=0x200a)||c==0x2028||c==0x2029||c==0x202f||c==0x205f||c==0x3000;
}
inline std::wstring wps_policy_normalized(std::wstring value){
    size_t first=0,last=value.size();
    while(first<last&&wps_policy_space(value[first]))++first;
    while(last>first&&wps_policy_space(value[last-1]))--last;
    value=value.substr(first,last-first);
    for(auto& c:value)if(c>=L'A'&&c<=L'Z')c=static_cast<wchar_t>(c+(L'a'-L'A'));
    return value;
}
inline std::wstring wps_policy_from_options(std::wstring policy,std::wstring preferred){
    policy=wps_policy_normalized(std::move(policy));
    if(!policy.empty()){
        for(auto const& alias:wps_policy_aliases)if(policy==alias.value)return alias.canonical;
        return L"invalid";
    }
    preferred=wps_policy_normalized(std::move(preferred));
    if(!preferred.empty()){
        for(auto const& alias:wps_preferred_aliases)if(preferred==alias.value)return alias.canonical;
        return L"invalid";
    }
    return desktop_default;
}
}
