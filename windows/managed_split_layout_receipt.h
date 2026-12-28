#pragma once
// Historical display only. A future explicit V3 host supplies stdout from
// its exact owned, naturally terminated SyncFirst child. This is not an
// authentication or current-file check and must never feed a badge/ACK.
#include <cmath>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <winrt/Windows.Foundation.Collections.h>
#include <winrt/Windows.Data.Json.h>

namespace managed_split_layout_receipt {
using Json=winrt::Windows::Data::Json::JsonObject;
struct Layout {
    uint64_t parts{},partBytes{},logicalBytes{},physicalMembers{};
};
inline bool digest(winrt::hstring const& value) noexcept {
    if(value.size()!=64)return false;
    for(auto ch:value)if(!((ch>=L'0'&&ch<=L'9')||(ch>=L'a'&&ch<=L'f')))return false;
    return true;
}
inline uint64_t integer(Json const& json,wchar_t const* key){
    const double n=json.GetNamedNumber(key);
    if(!std::isfinite(n)||n<0||n>9007199254740991.0||std::floor(n)!=n)throw winrt::hresult_invalid_argument();
    return static_cast<uint64_t>(n);
}
// The caller must establish exact command and owned image/terminal provenance.
// A false or unknown qualification is deliberately insufficient.
inline std::optional<Layout> parse_sync_first_stdout(std::wstring_view raw,bool qualifiedExactNaturalZero) noexcept {
    try {
        if(!qualifiedExactNaturalZero||raw.empty()||raw.size()>16384)return {};
        auto json=Json::Parse(winrt::hstring(raw));
        if(json.GetNamedString(L"mode")!=L"managed_split_v3"||
           json.GetNamedString(L"status")!=L"committed_baseline_observed"||
           integer(json,L"generation")!=1||
           !json.GetNamedBoolean(L"catalog_attached")||
           json.GetNamedBoolean(L"automatic_sync")||
           json.GetNamedBoolean(L"explorer_badge_published")||
           !digest(json.GetNamedString(L"logical_id"))||
           !digest(json.GetNamedString(L"proposal"))||
           !digest(json.GetNamedString(L"baseline_digest")))return {};
        auto v=json.GetNamedObject(L"verified_layout");
        Layout out{integer(v,L"data_parts"),integer(v,L"part_bytes"),integer(v,L"logical_bytes"),integer(v,L"physical_members")};
        constexpr uint64_t mib=1024*1024;
        if((out.partBytes!=4*mib&&out.partBytes!=8*mib)||
           out.logicalBytes<=out.partBytes||out.logicalBytes!=integer(v,L"wire_bytes")||
           out.parts<2||out.parts>127||out.parts!=1+(out.logicalBytes-1)/out.partBytes||
           out.physicalMembers!=out.parts+1||out.physicalMembers>128||
           !digest(v.GetNamedString(L"catalog_seal_digest"))||
           !digest(v.GetNamedString(L"sealed_manifest_digest")))return {};
        return out;
    } catch(...) {return {};}
}
inline std::wstring display(std::optional<Layout> const& value,bool zh){
    if(!value)return zh?L"无可显示的已验证分片回执；请核查原操作结果，不要自动重试。":L"No verified split receipt to display. Inspect the original operation before any retry.";
    auto const& v=*value;
    if(zh)return L"本次操作已验证的历史回执：数据分片 "+std::to_wstring(v.parts)+L" 个，分片配置 "+
        std::to_wstring(v.partBytes/(1024*1024))+L" MiB，逻辑数据 "+std::to_wstring(v.logicalBytes)+
        L" 字节，物理对象 "+std::to_wstring(v.physicalMembers)+L" 个（含非数据对象）。已加入本次目录提交；未发布资源管理器标记，未启用自动同步。此回执不证明文件当前状态。";
    return L"Verified receipt for this completed operation: "+std::to_wstring(v.parts)+L" Data parts, "+
        std::to_wstring(v.partBytes/(1024*1024))+L" MiB part profile, "+std::to_wstring(v.logicalBytes)+
        L" logical bytes, "+std::to_wstring(v.physicalMembers)+L" physical members (including non-Data objects). Catalogue attachment observed; no Explorer badge published or automatic sync enabled. This receipt does not prove current file state.";
}
}
