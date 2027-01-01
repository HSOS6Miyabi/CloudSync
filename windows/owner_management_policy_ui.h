#pragma once
#include "owner_qualification_ui.h"
// Strict wire model for separate policy changes. Current owner cohort supports
// no UI mutation capability advertisement yet. Merely parsing a valid preview
// or receiving a synthetic qualification receipt does not grant activation.
namespace owner_management_policy_ui {
using namespace owner_qualification_ui;
struct Change{
    Kind kind=Kind::History;bool enabled=false;std::optional<uint32_t> maxVersions;
    recycle_settings_ui::Strategy strategy=recycle_settings_ui::Strategy::ProviderDefault;
    std::optional<uint32_t> retentionDays;std::optional<uint64_t> retentionBytes;
    bool inactivePreference=false;
};
inline wchar_t const* change_wire(Change const& c){
    if(c.inactivePreference)return c.kind==Kind::History?L"configure_inactive_history_retention":L"configure_inactive_recycle_retention";
    return c.kind==Kind::History?L"history":L"recycle";
}
inline bool valid_change(Change const& c){
    if(c.inactivePreference&&(c.enabled||c.strategy!=recycle_settings_ui::Strategy::ProviderDefault))return false;
    if(c.kind==Kind::History)return (!c.maxVersions||*c.maxVersions>0)&&(!c.enabled||c.maxVersions.has_value())&&
        c.strategy==recycle_settings_ui::Strategy::ProviderDefault&&!c.retentionDays&&!c.retentionBytes;
    return !c.maxVersions&&(!c.retentionDays||*c.retentionDays>0)&&(!c.retentionBytes||(*c.retentionBytes>0&&*c.retentionBytes<=maxExact));
}
inline std::optional<Purpose> required_probe(Change const& change){
    if(!change.enabled)return {};
    if(change.kind==Kind::History&&change.maxVersions)return Purpose{Kind::History,*change.maxVersions,{},{}};
    if(change.kind==Kind::Recycle&&change.strategy==recycle_settings_ui::Strategy::MoveToOwnedTrash)
        return Purpose{Kind::Recycle,0,change.retentionDays,change.retentionBytes};
    return {};
}
inline bool proof_matches(Change const& c,Binding const& scope,std::optional<Receipt> const& receipt,uint64_t now){
    auto need=required_probe(c);
    return need?receipt&&receipt->matches(scope,*need,now):!receipt;
}
inline bool same_nullable(J const& object,wchar_t const* key,std::optional<uint64_t> value){
    if(value)return integer(object,key)==value;
    return !object.HasKey(key)||object.GetNamedValue(key).ValueType()==T::Null;
}
inline bool same_change(J const& envelope,Change const& c){
    auto j=envelope.GetNamedObject(L"change");
    if(j.GetNamedString(L"kind")!=change_wire(c))return false;
    if(c.inactivePreference){if(j.HasKey(L"enabled")||j.HasKey(L"strategy"))return false;}
    else if(j.GetNamedBoolean(L"enabled")!=c.enabled)return false;
    if(c.kind==Kind::History)return same_nullable(j,L"max_versions",c.maxVersions?std::optional<uint64_t>(*c.maxVersions):std::nullopt);
    if(!c.inactivePreference&&j.GetNamedString(L"strategy")!=recycle_settings_ui::strategy_wire(c.strategy))return false;
    auto retention=j.GetNamedObject(L"retention");
    return same_nullable(retention,L"days",c.retentionDays?std::optional<uint64_t>(*c.retentionDays):std::nullopt)&&same_nullable(retention,L"max_bytes",c.retentionBytes);
}
struct Preview{std::wstring token;bool nativeWarning=false;};
inline std::optional<Preview> parse_preview(J const& reply,Binding const& scope,Change const& change,std::optional<Receipt> const& proof,uint64_t now){
    try{
        if(!valid_scope(scope)||!valid_change(change)||!proof_matches(change,scope,proof,now)||!same_revision(reply,scope)||!same_change(reply,change)||
           !reply.GetNamedBoolean(L"confirmation_required")||!reply.GetNamedBoolean(L"changes_policy")||reply.GetNamedBoolean(L"deletes_payload")||
           integer(reply,L"expires_seconds")!=120)return {};
        if(proof){if(reply.GetNamedString(L"probe_proof")!=proof->proof)return {};}
        else if(!reply.HasKey(L"probe_proof")||reply.GetNamedValue(L"probe_proof").ValueType()!=T::Null)return {};
        Preview p{std::wstring(reply.GetNamedString(L"preview_token")),reply.GetNamedBoolean(L"native_warning_required")};
        if(!recycle_settings_ui::token_valid(p.token)||(change.inactivePreference&&p.nativeWarning))return {};
        return p;
    }catch(...){return {};}
}

inline winrt::Windows::Foundation::IAsyncOperation<int32_t> confirm_preview(
    Binding scope,Change change,Preview preview,FrameworkElement owner,std::function<bool()> current,uint64_t previewStarted){
    // 0=cancel/HOLD; 1=ordinary confirmation; 2=ordinary + native warning.
    // No command is sent here. Callers independently revalidate runtime
    // capability, scope and exact receipt before constructing Confirm.
    auto live=[&]{return owner&&current&&current()&&GetTickCount64()-previewStarted<120000;};
    if(!live()||!valid_scope(scope)||!valid_change(change)||!recycle_settings_ui::token_valid(preview.token))co_return 0;
    auto ask=[&](std::wstring title,std::wstring description)->winrt::Windows::Foundation::IAsyncOperation<ContentDialogResult>{
        ContentDialog dialog;dialog.XamlRoot(owner.XamlRoot());dialog.RequestedTheme(owner.ActualTheme());dialog.Title(box_value(hstring(title)));
        auto text=raw_text(hstring(description),14);text.TextWrapping(TextWrapping::Wrap);dialog.Content(text);
        dialog.PrimaryButtonText(hstring(ui::chinese()?L"确认":L"Confirm"));dialog.CloseButtonText(hstring(ui::chinese()?L"取消":L"Cancel"));dialog.DefaultButton(ContentDialogButton::Close);
        co_return co_await dialog.ShowAsync();
    };
    try{
        auto description=std::wstring(change.kind==Kind::History?(ui::chinese()?L"更改 CloudSync 历史策略。":L"Change the CloudSync history policy."):(ui::chinese()?L"更改工作区回收站策略。":L"Change the workspace recycle policy."));
        if(change.kind==Kind::History){
            description+=ui::chinese()?L" 每文件最大旧版本数：":L" Maximum old versions per file: ";
            description+=change.maxVersions?std::to_wstring(*change.maxVersions):(ui::chinese()?L"未指定":L"not specified");
        }else{
            if(!change.inactivePreference){
            description+=ui::chinese()?L" 回收策略：":L" Recycle strategy: ";
            description+=change.strategy==recycle_settings_ui::Strategy::MoveToOwnedTrash?(ui::chinese()?L"CloudSync 自有":L"CloudSync-owned"):
                change.strategy==recycle_settings_ui::Strategy::NativeProvider?(ui::chinese()?L"供应商原生":L"Provider native"):(ui::chinese()?L"供应商默认":L"Provider default");}
            description+=ui::chinese()?L"；保留天数：":L"; retention days: ";
            description+=change.retentionDays?std::to_wstring(*change.retentionDays):(ui::chinese()?L"无自动限制":L"no automatic limit");
            description+=ui::chinese()?L"；最大字节：":L"; maximum bytes: ";
            description+=change.retentionBytes?std::to_wstring(*change.retentionBytes):(ui::chinese()?L"无自动限制":L"no automatic limit");
        }
        if(change.inactivePreference)description+=ui::chinese()?L" 仅保存未启用功能的保留偏好，不改变启用状态或原生供应商保留策略。":L" Save inactive retention preference only; no activation or provider-native retention changes.";
        else description+=change.enabled?(ui::chinese()?L" 请求开启。":L" Request enable."):(ui::chinese()?L" 请求关闭。":L" Request disable.");
        description+=ui::chinese()?L" 此预览不删除任何数据，已有归档保留。工作区：\n":L" This preview does not delete payloads. Existing archives are retained. Workspace:\n";
        description+=scope.root;
        if(co_await ask(ui::chinese()?L"确认策略变更":L"Confirm policy change",description)!=ContentDialogResult::Primary||!live())co_return 0;
        if(!preview.nativeWarning)co_return 1;
        if(co_await ask(ui::chinese()?L"再次确认重复历史成本":L"Confirm additional history cost",
            ui::chinese()?L"供应商可能已经提供原生历史，或实际支持未知。CloudSync 历史可能重复保留完整旧文件，增加远端存储成本。仍要继续吗？":L"The provider may already offer native history, or its actual support is unknown. CloudSync history may retain duplicate complete old files and increase remote storage costs. Continue?")!=ContentDialogResult::Primary||!live())co_return 0;
        co_return 2;
    }catch(...){co_return 0;}
}
inline J request(Binding const& scope,Change const& change,std::optional<Receipt> const& proof,uint64_t now,std::optional<Preview> const& preview={},bool userConfirmed=false,bool nativeConfirmed=false){
    if(!valid_scope(scope)||!valid_change(change)||!proof_matches(change,scope,proof,now)||
        (preview?(!userConfirmed||nativeConfirmed!=preview->nativeWarning||!recycle_settings_ui::token_valid(preview->token)):(userConfirmed||nativeConfirmed)))
        throw std::runtime_error("invalid management policy request");
    J j,c,retention;
    auto put=[&](wchar_t const* key,std::wstring const& value){j.Insert(key,V::CreateStringValue(hstring(value)));};
    put(L"action",preview?L"management-policy-confirm":L"management-policy-preview");put(L"root",scope.root);put(L"state",scope.state);put(L"storage",scope.storage);
    j.Insert(L"expected_control_generation",V::CreateNumberValue(static_cast<double>(scope.revision.control)));
    j.Insert(L"expected_revision",V::CreateNumberValue(static_cast<double>(scope.revision.policy)));
    j.Insert(L"expected_split_revision",V::CreateNumberValue(static_cast<double>(scope.revision.split)));
    c.Insert(L"kind",V::CreateStringValue(change_wire(change)));if(!change.inactivePreference)c.Insert(L"enabled",V::CreateBooleanValue(change.enabled));
    if(change.kind==Kind::History)c.Insert(L"max_versions",change.maxVersions?V::CreateNumberValue(*change.maxVersions):V::CreateNullValue());
    else{
        if(!change.inactivePreference)c.Insert(L"strategy",V::CreateStringValue(hstring(recycle_settings_ui::strategy_wire(change.strategy))));
        if(change.retentionDays)retention.Insert(L"days",V::CreateNumberValue(*change.retentionDays));
        if(change.retentionBytes)retention.Insert(L"max_bytes",V::CreateNumberValue(static_cast<double>(*change.retentionBytes)));
        c.Insert(L"retention",retention);
    }
    j.Insert(L"management_policy_change",c);if(proof)put(L"management_probe_proof",proof->proof);
    if(preview){put(L"management_preview_token",preview->token);j.Insert(L"confirm_management_policy_change",V::CreateBooleanValue(true));j.Insert(L"confirm_management_native_warning",V::CreateBooleanValue(nativeConfirmed));}
    return j;
}
// Explicit per-operation admission from the live owner only. This never
// implies a capability to start history/recycle, delete or alter native trash.
inline bool inactive_retention_supported(J const& observation,Binding const& scope){
    try{return valid_scope(scope)&&same_revision(observation,scope)&&observation.GetNamedBoolean(L"management_policy_inactive_retention_supported",false);}
    catch(...){return false;}
}
inline bool inactive_retention_applied(J const& reply,Binding const& scope,Change const& change){
    try{
        if(!change.inactivePreference||!valid_scope(scope)||scope.revision.control>=maxExact||
           !reply.GetNamedBoolean(L"changes_policy")||reply.GetNamedBoolean(L"deletes_payload")||
           reply.GetNamedBoolean(L"processor_enabled")||reply.GetNamedBoolean(L"native_provider_retention_changed")||
           integer(reply,L"expected_control_generation")!=scope.revision.control+1||
           integer(reply,L"expected_revision")!=scope.revision.policy||integer(reply,L"expected_split_revision")!=scope.revision.split)return false;
        if(change.kind==Kind::History)return same_nullable(reply,L"history_max_versions",change.maxVersions?std::optional<uint64_t>(*change.maxVersions):std::nullopt);
        auto retention=reply.GetNamedObject(L"recycle_retention");
        return same_nullable(retention,L"days",change.retentionDays?std::optional<uint64_t>(*change.retentionDays):std::nullopt)&&same_nullable(retention,L"max_bytes",change.retentionBytes);
    }catch(...){return false;}
}
inline winrt::Windows::Foundation::IAsyncOperation<int32_t> save_inactive_retention(
    Binding scope,Change change,FrameworkElement owner,std::function<bool()> current){
    if(!valid_scope(scope)||!valid_change(change)||!change.inactivePreference||!owner||!current||!current())co_return Result::Held;
    winrt::apartment_context uiThread;
    auto invoke=[](J const& q){std::string response;std::wstring error;
        if(!desktop_ipc::processor_policy_json(to_string(q.Stringify()),response,error,60000)||response.empty())throw std::runtime_error("inactive preference unavailable");
        return J::Parse(to_hstring(response));};
    auto started=GetTickCount64();std::optional<Preview> preview;
    co_await winrt::resume_background();
    try{auto reply=invoke(request(scope,change,{},started));preview=parse_preview(reply,scope,change,{},GetTickCount64());}catch(...){}
    co_await uiThread;
    if(!current())co_return Result::Stale;
    if(!preview||GetTickCount64()-started>=120000)co_return Result::Held;
    int32_t consent=0;
    try{consent=co_await confirm_preview(scope,change,*preview,owner,current,started);}catch(...){}
    if(!current())co_return Result::Stale;
    if(consent!=1)co_return Result::Cancelled;
    if(GetTickCount64()-started>=120000)co_return Result::Held;
    bool applied=false;
    co_await winrt::resume_background();
    try{auto reply=invoke(request(scope,change,{},GetTickCount64(),preview,true,false));applied=inactive_retention_applied(reply,scope,change);}catch(...){}
    co_await uiThread;
    if(!current())co_return Result::Stale;
    co_return applied?Result::Qualified:Result::Unknown;
}
inline bool seed_scope(Binding const& b){
    return b.observed&&!b.root.empty()&&!b.state.empty()&&!b.storage.empty()&&b.revision==recycle_settings_ui::Revision{};
}
inline bool seed_supported(J const& snapshot,Binding const& scope){
    try{return seed_scope(scope)&&same_revision(snapshot,scope)&&snapshot.GetNamedBoolean(L"initial_policy_seed_supported",false);}
    catch(...){return false;}
}
inline J seed_request(Binding const& scope){
    if(!seed_scope(scope))throw std::runtime_error("initial owner policy requires exact absent revision");
    J j;j.Insert(L"action",V::CreateStringValue(L"initialize-owner-policy"));
    j.Insert(L"root",V::CreateStringValue(hstring(scope.root)));j.Insert(L"state",V::CreateStringValue(hstring(scope.state)));j.Insert(L"storage",V::CreateStringValue(hstring(scope.storage)));
    j.Insert(L"expected_control_generation",V::CreateNumberValue(0));j.Insert(L"expected_revision",V::CreateNumberValue(0));j.Insert(L"expected_split_revision",V::CreateNumberValue(0));return j;
}
inline bool seed_applied(J const& reply){
    return integer(reply,L"expected_control_generation")==1&&integer(reply,L"expected_revision")==1&&integer(reply,L"expected_split_revision")==0;
}
inline winrt::Windows::Foundation::IAsyncOperation<int32_t> seed(
    Binding scope,FrameworkElement owner,std::function<bool()> current){
    if(!seed_scope(scope)||!owner||!current||!current())co_return Result::Held;
    winrt::apartment_context uiThread;bool confirmed=false;
    try{
        ContentDialog dialog;dialog.XamlRoot(owner.XamlRoot());dialog.RequestedTheme(owner.ActualTheme());
        dialog.Title(box_value(hstring(ui::chinese()?L"初始化工作区管理策略":L"Initialize workspace management policy")));
        auto message=std::wstring(ui::chinese()?L"创建缺失的初始策略记录，保留现有处理设置，不开启历史或自主回收站、不操作文件。工作区：\n":L"Create the missing initial policy record, preserving existing processing settings. No history or managed recycle activation and no file changes. Workspace:\n")+scope.root;
        auto text=raw_text(hstring(message),14);text.TextWrapping(TextWrapping::Wrap);dialog.Content(text);
        dialog.PrimaryButtonText(hstring(ui::chinese()?L"初始化策略":L"Initialize policy"));dialog.CloseButtonText(hstring(ui::chinese()?L"取消":L"Cancel"));dialog.DefaultButton(ContentDialogButton::Close);
        confirmed=co_await dialog.ShowAsync()==ContentDialogResult::Primary;
    }catch(...){}
    if(!current())co_return Result::Stale;
    if(!confirmed)co_return Result::Cancelled;
    bool applied=false;
    co_await winrt::resume_background();
    try{
        std::string response;std::wstring error;auto q=seed_request(scope);
        if(desktop_ipc::processor_policy_json(to_string(q.Stringify()),response,error,60000)&&!response.empty())
            applied=seed_applied(J::Parse(to_hstring(response)));
    }catch(...){}
    co_await uiThread;
    if(!current())co_return Result::Stale;
    // Qualified here means exact initialization receipt only. Not feature or
    // probe qualification. Caller must expose the distinction.
    co_return applied?Result::Qualified:Result::Unknown;
}
}
