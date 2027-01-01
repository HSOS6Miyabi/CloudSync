#pragma once
#include "recycle_settings_request.h"
// Shared explicit capability probe. No automatic policy changes, group
// mutations, or provider-specific UI choices.
namespace owner_qualification_ui {
using J=winrt::Windows::Data::Json::JsonObject;
using V=winrt::Windows::Data::Json::JsonValue;
using T=winrt::Windows::Data::Json::JsonValueType;
using Binding=recycle_settings_ui::Binding;
enum class Kind{History,Recycle};
struct Purpose{
    Kind kind=Kind::History;uint32_t maxVersions=0;
    std::optional<uint32_t> retentionDays;std::optional<uint64_t> retentionBytes;
};
inline constexpr uint64_t maxExact=9007199254740991ULL;
inline wchar_t const* wire(Kind kind){return kind==Kind::History?L"history_move_and_archive":L"managed_recycle";}
inline bool valid(Purpose const& p){
    return p.kind==Kind::History?p.maxVersions>0&&!p.retentionDays&&!p.retentionBytes:
        !p.maxVersions&&(!p.retentionDays||*p.retentionDays>0)&&(!p.retentionBytes||(*p.retentionBytes>0&&*p.retentionBytes<=maxExact));
}
inline std::optional<uint64_t> integer(J const& j,wchar_t const* name){
    if(!j.HasKey(name)||j.GetNamedValue(name).ValueType()!=T::Number)return {};
    auto n=j.GetNamedNumber(name);if(!std::isfinite(n)||n<0||n>static_cast<double>(maxExact)||std::floor(n)!=n)return {};
    return static_cast<uint64_t>(n);
}
inline bool supports(J const& response,Kind kind){
    try{
        if(!response.GetNamedBoolean(L"qualification_preview_supported",false))return false;
        for(auto const& x:response.GetNamedArray(L"qualification_purposes"))
            if(x.ValueType()==T::String&&x.GetString()==wire(kind))return true;
    }catch(...){}
    return false;
}
inline bool same_purpose(J const& response,Purpose const& p){
    auto object=response.GetNamedObject(L"purpose");
    if(object.GetNamedString(L"purpose")!=wire(p.kind))return false;
    if(p.kind==Kind::History)return integer(object,L"max_versions")==p.maxVersions;
    auto retention=object.GetNamedObject(L"retention");
    auto match=[&](wchar_t const* key,std::optional<uint64_t> value){
        if(value)return integer(retention,key)==value;
        return !retention.HasKey(key)||retention.GetNamedValue(key).ValueType()==T::Null;
    };
    return match(L"days",p.retentionDays?std::optional<uint64_t>{*p.retentionDays}:std::nullopt)&&match(L"max_bytes",p.retentionBytes);
}
inline bool same_revision(J const& j,Binding const& scope){
    return integer(j,L"expected_control_generation")==scope.revision.control&&
        integer(j,L"expected_revision")==scope.revision.policy&&integer(j,L"expected_split_revision")==scope.revision.split;
}
inline bool valid_scope(Binding const& b){
    return b.observed&&!b.root.empty()&&!b.state.empty()&&!b.storage.empty()&&b.revision.control>0&&
        b.revision.control<=maxExact&&b.revision.policy<=maxExact&&b.revision.split<=maxExact;
}
inline J request(Binding const& scope,Purpose const& p,std::wstring const& token={}){
    if(!valid_scope(scope)||!valid(p)||(!token.empty()&&!recycle_settings_ui::token_valid(token)))throw std::runtime_error("invalid qualification scope");
    J j,purpose,retention;
    auto put=[&](wchar_t const* key,std::wstring const& value){j.Insert(key,V::CreateStringValue(hstring(value)));};
    put(L"action",token.empty()?L"qualification-preview":L"qualification-confirm");
    put(L"root",scope.root);put(L"state",scope.state);put(L"storage",scope.storage);
    j.Insert(L"expected_control_generation",V::CreateNumberValue(static_cast<double>(scope.revision.control)));
    j.Insert(L"expected_revision",V::CreateNumberValue(static_cast<double>(scope.revision.policy)));
    j.Insert(L"expected_split_revision",V::CreateNumberValue(static_cast<double>(scope.revision.split)));
    purpose.Insert(L"purpose",V::CreateStringValue(wire(p.kind)));
    if(p.kind==Kind::History)purpose.Insert(L"max_versions",V::CreateNumberValue(p.maxVersions));
    else{
        if(p.retentionDays)retention.Insert(L"days",V::CreateNumberValue(*p.retentionDays));
        if(p.retentionBytes)retention.Insert(L"max_bytes",V::CreateNumberValue(static_cast<double>(*p.retentionBytes)));
        purpose.Insert(L"retention",retention);
    }
    j.Insert(L"qualification_purpose",purpose);
    if(!token.empty()){put(L"qualification_preview_token",token);j.Insert(L"confirm_synthetic_probe",V::CreateBooleanValue(true));}
    return j;
}
struct Receipt{
    Binding scope;Purpose purpose;std::wstring proof;uint64_t receivedMs=0;
    bool matches(Binding const& current,Purpose const& proposed,uint64_t now)const{
        return valid_scope(current)&&scope==current&&valid(proposed)&&purpose.kind==proposed.kind&&
            purpose.maxVersions==proposed.maxVersions&&purpose.retentionDays==proposed.retentionDays&&
            purpose.retentionBytes==proposed.retentionBytes&&recycle_settings_ui::token_valid(proof)&&
            receivedMs>0&&now>=receivedMs&&now-receivedMs<600000;
    }
};
enum Result:int32_t{Held=0,Cancelled=1,Qualified=2,Unknown=3,Stale=4};
inline winrt::Windows::Foundation::IAsyncOperation<int32_t> verify(
    Binding scope,Purpose purpose,FrameworkElement owner,std::function<bool()> stillCurrent,std::shared_ptr<Receipt> receipt={}){
    if(receipt)*receipt={};
    if(!valid_scope(scope)||!valid(purpose)||!owner||!stillCurrent||!stillCurrent())co_return Held;
    winrt::apartment_context uiThread;
    auto invoke=[](J const& j){
        std::string response;std::wstring error;
        if(!desktop_ipc::processor_policy_json(to_string(j.Stringify()),response,error,60000)||response.empty())
            throw std::runtime_error("qualification unavailable");
        return J::Parse(to_hstring(response));
    };
    auto started=GetTickCount64();std::wstring token;bool preview=false;
    co_await winrt::resume_background();
    try{
        auto reply=invoke(request(scope,purpose));token=std::wstring(reply.GetNamedString(L"preview_token"));
        preview=same_purpose(reply,purpose)&&same_revision(reply,scope)&&recycle_settings_ui::token_valid(token)&&
            reply.GetNamedBoolean(L"confirmation_required")&&reply.GetNamedBoolean(L"synthetic_probe_only")&&
            !reply.GetNamedBoolean(L"changes_policy")&&integer(reply,L"expires_seconds")==120;
    }catch(...){}
    co_await uiThread;
    if(!stillCurrent())co_return Stale;
    if(!preview||GetTickCount64()-started>=120000)co_return Held;
    bool confirmed=false;
    try{
        ContentDialog dialog;dialog.XamlRoot(owner.XamlRoot());dialog.RequestedTheme(owner.ActualTheme());
        dialog.Title(box_value(hstring(ui::chinese()?L"验证此工作区能力":L"Verify this workspace capability")));
        auto description=std::wstring(purpose.kind==Kind::History?
            (ui::chinese()?L"仅测试历史归档所需的合成对象操作。":L"Test only synthetic objects needed for history archive."):
            (ui::chinese()?L"仅测试 CloudSync 自有回收站所需的合成对象操作。":L"Test only synthetic objects needed for CloudSync-owned recycle."));
        description+=ui::chinese()?L" 不会开启功能、变更现有策略、操作真实文件或供应商原生历史/回收站。工作区：\n":L" No feature activation, policy change, real file operations or provider-native history/trash. Workspace:\n";
        description+=scope.root;
        auto content=raw_text(hstring(description),14);content.TextWrapping(TextWrapping::Wrap);dialog.Content(content);
        dialog.PrimaryButtonText(hstring(ui::chinese()?L"确认合成测试":L"Confirm synthetic test"));dialog.CloseButtonText(hstring(ui::chinese()?L"取消":L"Cancel"));dialog.DefaultButton(ContentDialogButton::Close);
        confirmed=co_await dialog.ShowAsync()==ContentDialogResult::Primary;
    }catch(...){}
    if(!stillCurrent())co_return Stale;
    if(!confirmed)co_return Cancelled;
    if(GetTickCount64()-started>=120000)co_return Held;
    bool qualified=false;std::wstring measuredProof;
    co_await winrt::resume_background();
    try{
        // The actual owner matches and consumes the nonce with its own fresh
        // readiness seal. IPC reply is correlated to this exact confirm call.
        auto reply=invoke(request(scope,purpose,token));
        measuredProof=std::wstring(reply.GetNamedString(L"probe_proof"));
        qualified=same_purpose(reply,purpose)&&same_revision(reply,scope)&&recycle_settings_ui::token_valid(measuredProof)&&
            reply.GetNamedBoolean(L"synthetic_probe_qualified")&&!reply.GetNamedBoolean(L"changes_policy")&&!reply.GetNamedBoolean(L"native_provider_qualified");
    }catch(...){}
    co_await uiThread;
    if(!stillCurrent())co_return Stale;
    if(qualified&&receipt)*receipt={scope,purpose,std::move(measuredProof),GetTickCount64()};
    co_return qualified?Qualified:Unknown;
}
}
