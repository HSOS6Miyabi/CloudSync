#pragma once
#include <winrt/Windows.Data.Json.h>
#include <cmath>
#include <cstdint>
#include <optional>
#include <string>

// Shared read-only projection of the exact owner Observe extension. No
// capability inference, operation token, provider name, or fallback to zero.
namespace reference_inventory_ui {
using J=winrt::Windows::Data::Json::JsonObject;
using T=winrt::Windows::Data::Json::JsonValueType;
enum class State { NotReported, Hold, VerifiedReadonly };
struct Summary {
    State state=State::NotReported;
    uint64_t generation=0,historyVersions=0,trashGroups=0,trashMembers=0;
    std::wstring headDigest;
    bool historyPage=false,recyclePage=false;
    bool operator==(Summary const&) const=default;
};
inline Summary held() noexcept{return {State::Hold};}
inline bool reported(Summary const& s) noexcept{return s.state!=State::NotReported;}
inline std::optional<uint64_t> integer(J const& obj,wchar_t const* key,uint64_t max){
    if(!obj.HasKey(key)||obj.GetNamedValue(key).ValueType()!=T::Number)return {};
    const auto n=obj.GetNamedNumber(key);
    if(!std::isfinite(n)||n<0||n>static_cast<double>(max)||std::floor(n)!=n)return {};
    return static_cast<uint64_t>(n);
}
inline bool exact_digest(std::wstring const& value){
    if(value.size()!=64)return false;
    bool nonzero=false;
    for(wchar_t c:value){if(!((c>=L'0'&&c<=L'9')||(c>=L'a'&&c<=L'f')))return false;nonzero|=c!=L'0';}
    return nonzero;
}
inline Summary decode(J const& result) noexcept{
    try{
        if(!result.HasKey(L"reference_inventory_state")&&!result.HasKey(L"reference_inventory")&&
           !result.HasKey(L"reference_inventory_origin")&&!result.HasKey(L"reference_management_mutation_supported"))return {};
        if(result.GetNamedString(L"reference_inventory_origin")!=L"cloudsync_owned_pack_reference"||
           result.GetNamedBoolean(L"reference_management_mutation_supported")||
           result.GetNamedString(L"reference_inventory_state")!=L"verified_readonly")return held();
        auto body=result.GetNamedObject(L"reference_inventory");
        if(!body.GetNamedBoolean(L"complete_for_selected_scope")||
           !exact_digest(std::wstring(body.GetNamedString(L"head_pointer_digest"))))return held();
        const auto generation=integer(body,L"head_generation",9007199254740991ULL);
        constexpr uint64_t maxRefs=1000000;
        const auto history=integer(body,L"selected_history_versions",maxRefs),groups=integer(body,L"selected_trash_groups",maxRefs),members=integer(body,L"selected_trash_members",maxRefs);
        if(!generation||!*generation||!history||!groups||!members||*groups>*members||
           (*groups==0)!=(*members==0)||*history+*members>maxRefs)return held();
        return {State::VerifiedReadonly,*generation,*history,*groups,*members,
            std::wstring(body.GetNamedString(L"head_pointer_digest")),
            result.GetNamedBoolean(L"reference_history_page_supported",false),
            result.GetNamedBoolean(L"reference_recycle_page_supported",false)};
    }catch(...){return held();}
}
inline std::wstring history_text(Summary const& s,bool zh){
    if(!reported(s))return {};
    if(s.state!=State::VerifiedReadonly)return zh?L"CloudSync 自有打包历史（选定范围）：尚未核验，数量未知。":L"CloudSync-owned packed history (selected scope): unverified, count unknown.";
    return (zh?L"CloudSync 自有打包历史（选定范围，只读）：":L"CloudSync-owned packed history (selected scope, read-only): ")+
        std::to_wstring(s.historyVersions)+(zh?L" 个旧版本引用。不可据此清理或判断已释放空间。":L" old-version references. This does not authorize cleanup or indicate reclaimed storage.");
}
inline std::wstring recycle_text(Summary const& s,bool zh){
    if(!reported(s))return {};
    if(s.state!=State::VerifiedReadonly)return zh?L"CloudSync 自有打包回收（选定范围）：尚未核验，数量未知。":L"CloudSync-owned packed recycle (selected scope): unverified, count unknown.";
    return (zh?L"CloudSync 自有打包回收（选定范围，只读）：":L"CloudSync-owned packed recycle (selected scope, read-only): ")+
        std::to_wstring(s.trashGroups)+(zh?L" 个回收组，":L" recycled groups, ")+std::to_wstring(s.trashMembers)+
        (zh?L" 个成员引用。预览、还原和清理尚不可用。":L" member references. Preview, restore and cleanup are not available.");
}
} // namespace reference_inventory_ui
