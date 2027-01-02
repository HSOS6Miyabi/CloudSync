#pragma once
#include "owner_qualification_ui.h"
#include <atomic>

// OP11 initial route promotion has a distinct absent-revision Observe
// contract. Only the owner can qualify a never-dispatched Direct S3 root.
namespace initial_route_owner_ui {
using namespace owner_qualification_ui;
constexpr uint64_t mib=1024ULL*1024, ttlMs=120000;
enum class Format{Off,Rclone,OpenList};
struct Selection{
    bool pack=false;Format format=Format::Off;
    uint64_t threshold=0,part=0,packTarget=16*mib;
    bool operator==(Selection const&)const=default;
};
inline bool valid(Selection const& s){
    if(!s.pack&&s.format==Format::Off)return false;
    if(s.packTarget!=8*mib&&s.packTarget!=16*mib&&s.packTarget!=32*mib)return false;
    if(s.format==Format::Off)return !s.threshold&&!s.part;
    return (s.format==Format::Rclone||s.format==Format::OpenList)&&
        s.part>=4*mib&&s.part<=256*mib&&s.threshold>=s.part&&s.threshold<=64*1024*mib;
}
inline bool bound(Binding const& b){
    return b.observed&&!b.root.empty()&&!b.state.empty()&&!b.storage.empty();
}
inline bool revisions_valid(Binding const& b){
    auto r=b.revision;
    return (r.control==0&&r.policy==0&&r.split==0)||
        (r.control>0&&r.policy>0&&r.control<=maxExact&&r.policy<=maxExact&&r.split<=maxExact);
}
inline bool token_valid(std::wstring const& token){
    return recycle_settings_ui::token_valid(token)&&token.find_first_not_of(L'0')!=std::wstring::npos;
}
inline wchar_t const* format_wire(Format format){
    return format==Format::Rclone?L"rclone_simple_json":L"open_list_folder";
}
inline J selection_json(Selection const& s){
    if(!valid(s))throw std::runtime_error("invalid initial route selection");
    J j,split;
    j.Insert(L"pack",V::CreateBooleanValue(s.pack));
    j.Insert(L"pack_target_bytes",V::CreateNumberValue(static_cast<double>(s.packTarget)));
    split.Insert(L"mode",V::CreateStringValue(s.format==Format::Off?L"off":L"configured"));
    if(s.format!=Format::Off){
        split.Insert(L"format",V::CreateStringValue(format_wire(s.format)));
        split.Insert(L"threshold_bytes",V::CreateNumberValue(static_cast<double>(s.threshold)));
        split.Insert(L"part_bytes",V::CreateNumberValue(static_cast<double>(s.part)));
    }
    j.Insert(L"split",split);return j;
}
inline bool same_selection(J const& j,Selection const& s) noexcept{
    try{
        if(!valid(s)||j.Size()!=3||j.GetNamedBoolean(L"pack")!=s.pack||integer(j,L"pack_target_bytes")!=s.packTarget)return false;
        auto split=j.GetNamedObject(L"split");
        if(s.format==Format::Off)return split.Size()==1&&split.GetNamedString(L"mode")==L"off";
        return split.Size()==4&&split.GetNamedString(L"mode")==L"configured"&&split.GetNamedString(L"format")==format_wire(s.format)&&
            integer(split,L"threshold_bytes")==s.threshold&&integer(split,L"part_bytes")==s.part;
    }catch(...){return false;}
}
inline J common(Binding const& b,wchar_t const* action){
    if(!bound(b)||!revisions_valid(b))throw std::runtime_error("initial route scope held");
    J j;auto put=[&](wchar_t const* k,std::wstring const& v){j.Insert(k,V::CreateStringValue(hstring(v)));};
    put(L"action",action);put(L"root",b.root);put(L"state",b.state);put(L"storage",b.storage);
    j.Insert(L"expected_control_generation",V::CreateNumberValue(static_cast<double>(b.revision.control)));
    j.Insert(L"expected_revision",V::CreateNumberValue(static_cast<double>(b.revision.policy)));
    j.Insert(L"expected_split_revision",V::CreateNumberValue(static_cast<double>(b.revision.split)));
    return j;
}
inline J observe_request(Binding b){
    b.revision={};return common(b,L"initial-route-observe");
}
inline std::optional<Binding> observed(J const& j,Binding b) noexcept{
    try{
        if(!bound(b)||!j.GetNamedBoolean(L"eligible")||!j.GetNamedBoolean(L"workspace_key_required")||
           !j.GetNamedBoolean(L"workspace_key_ready")||!j.GetNamedBoolean(L"qualification_still_required")||
           !j.GetNamedBoolean(L"experimental_packing")||!j.GetNamedBoolean(L"layout_irreversible"))return {};
        auto c=integer(j,L"expected_control_generation"),p=integer(j,L"expected_revision"),s=integer(j,L"expected_split_revision");
        if(!c||!p||!s)return {};
        b.revision={*c,*p,*s};return revisions_valid(b)?std::optional<Binding>{std::move(b)}:std::nullopt;
    }catch(...){return {};}
}
inline J preview_request(Binding const& b,Selection const& selection){
    auto j=common(b,L"initial-route-preview");j.Insert(L"initial_route_selection",selection_json(selection));return j;
}
struct Preview{
    Binding binding;Selection selection;std::wstring token;uint64_t started=0;
};
inline bool fresh(Preview const& p,uint64_t now){
    return p.started&&now>=p.started&&now-p.started<ttlMs&&token_valid(p.token)&&bound(p.binding)&&revisions_valid(p.binding)&&valid(p.selection);
}
inline std::optional<Preview> decoded_preview(J const& j,Binding const& b,Selection const& s,uint64_t started,uint64_t now) noexcept{
    try{
        if(!same_revision(j,b)||!same_selection(j.GetNamedObject(L"selection"),s)||
           !j.GetNamedBoolean(L"confirmation_required")||!j.GetNamedBoolean(L"qualification_writes_after_confirm")||
           !j.GetNamedBoolean(L"layout_irreversible")||j.GetNamedBoolean(L"experimental_packing")!=s.pack||
           integer(j,L"expires_seconds")!=120)return {};
        Preview p{b,s,std::wstring(j.GetNamedString(L"preview_token")),started};return fresh(p,now)?std::optional<Preview>{std::move(p)}:std::nullopt;
    }catch(...){return {};}
}
inline std::optional<J> confirm_request(Preview const& p,Binding const& current,Selection const& s,bool explicitConfirm,uint64_t now){
    if(!explicitConfirm||!fresh(p,now)||p.binding!=current||p.selection!=s)return {};
    auto j=common(current,L"initial-route-confirm");j.Insert(L"initial_route_selection",selection_json(s));
    j.Insert(L"initial_route_preview_token",V::CreateStringValue(hstring(p.token)));
    j.Insert(L"confirm_initial_route_activation",V::CreateBooleanValue(true));return j;
}
inline bool applied(J const& j,Preview const& p) noexcept{
    try{
        if(!j.GetNamedBoolean(L"activated")||integer(j,L"phase")!=2||j.GetNamedBoolean(L"experimental_packing")!=p.selection.pack)return false;
        auto c=integer(j,L"expected_control_generation"),r=integer(j,L"expected_revision"),s=integer(j,L"expected_split_revision");auto old=p.binding.revision;
        auto advanced=[](std::optional<uint64_t> n,uint64_t v){return n&&*n>0&&(*n==v||(v<maxExact&&*n==v+1));};
        return c&&old.control<maxExact&&*c==old.control+1&&advanced(r,old.policy)&&advanced(s,old.split);
    }catch(...){return false;}
}
inline std::optional<uint64_t> positive_mib(std::wstring const& text,uint64_t max){
    if(text.empty())return {};
    uint64_t n=0;
    for(auto ch:text){if(ch<L'0'||ch>L'9'||n>(max-uint64_t(ch-L'0'))/10)return {};n=n*10+uint64_t(ch-L'0');}
    return n&&n<=max?std::optional<uint64_t>{n*mib}:std::nullopt;
}
inline std::wstring label(wchar_t const* en,wchar_t const* cn){return ui::chinese()?cn:en;}
inline std::wstring selection_summary(Selection const& s){
    auto text=label(L"Experimental small-file packing: ",L"实验性小文件打包：");
    text+=s.pack?label(L"On",L"开启"):label(L"Off",L"关闭");
    if(s.pack)text+=L" ("+std::to_wstring(s.packTarget/mib)+L" MiB)";
    text+=L"\n"+label(L"Large-file splitting: ",L"大文件分块：");
    if(s.format==Format::Off)text+=label(L"Off",L"关闭");
    else{
        text+=s.format==Format::Rclone?L"rclone (Simple JSON)":L"OpenList (.folder)";
        text+=L" — "+label(L"threshold ",L"阈值 ")+std::to_wstring(s.threshold/mib)+L" MiB, "+label(L"part ",L"分片 ")+std::to_wstring(s.part/mib)+L" MiB";
    }return text;
}

enum Result:int32_t{Held=0,Cancelled=1,Applied=2,Unknown=3,Stale=4,InvalidSelection=5};
inline winrt::Windows::Foundation::IAsyncOperation<int32_t> activate(
    Binding base,FrameworkElement owner,std::function<bool()> stillCurrent,std::function<void()> beforeConfirm){
    if(!bound(base)||!owner||!stillCurrent||!beforeConfirm||!stillCurrent())co_return Held;
    winrt::apartment_context uiThread;
    auto invoke=[](J const& j){
        // Non-null immutable false token opts out of transport retry/reset.
        // This is NOT cancellation of an already-dispatched mutation.
        std::atomic<bool> singleAttempt{false};std::string response;std::wstring error;
        if(!desktop_ipc::processor_policy_json(to_string(j.Stringify()),response,error,60000,&singleAttempt)||response.empty())
            throw std::runtime_error("initial route owner response unavailable");
        return J::Parse(to_hstring(response));
    };
    std::optional<Binding> observation;
    co_await winrt::resume_background();
    try{observation=observed(invoke(observe_request(base)),base);}catch(...){}
    co_await uiThread;
    if(!stillCurrent())co_return Stale;
    if(!observation)co_return Held;
    Selection selection;bool chosen=false;
    try{
        ContentDialog dialog;dialog.XamlRoot(owner.XamlRoot());dialog.RequestedTheme(owner.ActualTheme());
        dialog.Title(box_value(hstring(label(L"Select initial storage layout",L"选择初始存储布局"))));
        StackPanel form;form.Spacing(8);
        auto note=raw_text(hstring(label(L"The live owner verified this original unused workspace and its existing key. The next step only previews your exact selection. No content encryption is enabled or new key created.",L"实时 Owner 已核验此未使用的原始工作区及现有密钥。下一步只预览所选方案，不开启内容加密，也不创建密钥。")),13);
        note.TextWrapping(TextWrapping::Wrap);form.Children().Append(note);
        CheckBox pack;pack.Content(box_value(hstring(label(L"Small-file packing (Experimental)",L"小文件打包（实验性）"))));pack.IsChecked(false);
        Automation::AutomationProperties::SetAutomationId(pack,L"InitialRoutePack");form.Children().Append(pack);
        ComboBox target;target.Header(box_value(hstring(label(L"Pack target (MiB)",L"打包目标大小（MiB）"))));for(auto n:{L"8",L"16",L"32"})target.Items().Append(box_value(hstring(n)));target.SelectedIndex(1);
        Automation::AutomationProperties::SetAutomationId(target,L"InitialRoutePackTarget");form.Children().Append(target);
        ComboBox split;split.Header(box_value(hstring(label(L"Large-file split",L"大文件分块"))));
        for(auto n:{label(L"Off",L"关闭"),std::wstring(L"rclone (Simple JSON)"),std::wstring(L"OpenList (.folder)")})split.Items().Append(box_value(hstring(n)));split.SelectedIndex(0);
        Automation::AutomationProperties::SetAutomationId(split,L"InitialRouteSplit");form.Children().Append(split);
        TextBox threshold,part;threshold.Header(box_value(hstring(label(L"Split threshold (MiB, up to 65536)",L"分块阈值（MiB，最大 65536）"))));threshold.Text(L"1024");
        part.Header(box_value(hstring(label(L"Split part (MiB, 4–256)",L"分块分片（MiB，4–256）"))));part.Text(L"256");
        Automation::AutomationProperties::SetAutomationId(threshold,L"InitialRouteSplitThreshold");Automation::AutomationProperties::SetAutomationId(part,L"InitialRouteSplitPart");
        form.Children().Append(threshold);form.Children().Append(part);
        auto warning=raw_text(hstring(L""),12);warning.TextWrapping(TextWrapping::Wrap);form.Children().Append(warning);
        dialog.Content(form);dialog.PrimaryButtonText(hstring(label(L"Preview selection",L"预览所选方案")));
        dialog.CloseButtonText(hstring(label(L"Cancel",L"取消")));dialog.DefaultButton(ContentDialogButton::Close);
        auto primary=dialog.PrimaryButtonClick([&](auto&&,auto const& args){
            Selection proposed;proposed.pack=pack.IsChecked()&&pack.IsChecked().Value();
            auto targetIdx=target.SelectedIndex(),splitIdx=split.SelectedIndex();
            if(targetIdx>=0&&targetIdx<=2&&splitIdx>=0&&splitIdx<=2){
                proposed.packTarget=(8ULL<<targetIdx)*mib;
                proposed.format=splitIdx==0?Format::Off:splitIdx==1?Format::Rclone:Format::OpenList;
                if(splitIdx!=0){proposed.threshold=positive_mib(std::wstring(threshold.Text()),65536).value_or(0);proposed.part=positive_mib(std::wstring(part.Text()),256).value_or(0);}
                if(valid(proposed)){selection=proposed;chosen=true;return;}
            }
            warning.Text(hstring(label(L"Select packing or a valid split format and sizes.",L"请选择打包，或选择有效的分块格式和大小。")));
            args.Cancel(true);
        });
        auto answer=co_await dialog.ShowAsync();dialog.PrimaryButtonClick(primary);
        chosen=chosen&&answer==ContentDialogResult::Primary;
    }catch(...){co_return Held;}
    if(!stillCurrent())co_return Stale;
    if(!chosen)co_return Cancelled;
    if(!valid(selection))co_return InvalidSelection;
    const auto started=GetTickCount64();std::optional<Preview> preview;
    co_await winrt::resume_background();
    try{preview=decoded_preview(invoke(preview_request(*observation,selection)),*observation,selection,started,GetTickCount64());}catch(...){}
    co_await uiThread;
    if(!stillCurrent())co_return Stale;
    if(!preview||!fresh(*preview,GetTickCount64()))co_return Held;
    bool confirmed=false;
    try{
        ContentDialog dialog;dialog.XamlRoot(owner.XamlRoot());dialog.RequestedTheme(owner.ActualTheme());
        dialog.Title(box_value(hstring(label(L"Confirm irreversible layout activation",L"确认不可逆的布局启用"))));
        auto body=label(L"Confirmation activates this storage layout and performs the owner's necessary synthetic qualification writes. An already-used workspace is not eligible. Content encryption is not switched on; the existing workspace key is used only as required. Do not retry an uncertain result. Workspace:\n",L"确认会启用此存储布局，并执行 Owner 所需的合成资格验证写操作。已使用的工作区不符合资格。不会开启内容加密，仅按布局要求使用现有工作区密钥。结果不确定时不要重试。工作区：\n");
        body+=base.root+L"\n\n"+selection_summary(selection);
        if(selection.pack)body+=L"\n\n"+label(L"Packing is experimental: provider-native recycle/history is unavailable for packed members.",L"打包为实验性特性：已打包成员不能使用供应商原生回收站和历史版本。");
        auto content=raw_text(hstring(body),13);content.TextWrapping(TextWrapping::Wrap);dialog.Content(content);
        dialog.PrimaryButtonText(hstring(label(L"Confirm activation",L"确认启用")));dialog.CloseButtonText(hstring(label(L"Cancel",L"取消")));dialog.DefaultButton(ContentDialogButton::Close);
        confirmed=co_await dialog.ShowAsync()==ContentDialogResult::Primary;
    }catch(...){}
    if(!stillCurrent())co_return Stale;
    if(!confirmed)co_return Cancelled;
    auto request=confirm_request(*preview,*observation,selection,true,GetTickCount64());if(!request)co_return Held;
    beforeConfirm(); // UI is now fail-closed until actual result/reopen.
    bool ok=false;
    co_await winrt::resume_background();
    // Only one dispatch; a transport or owner timeout cannot authorize retry.
    try{if(fresh(*preview,GetTickCount64()))ok=applied(invoke(*request),*preview);}catch(...){}
    co_await uiThread;
    co_return ok?Applied:Unknown;
}
} // namespace initial_route_owner_ui
