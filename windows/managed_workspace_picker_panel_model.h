#pragma once
// Inactive prospective view/model. No process launch, key, UI route, persistence
// or policy change. Production admission is absent until independently wired.
#include "managed_workspace_picker_transport.h"
#include "transparent_name_crypt.h"
namespace managed_workspace_picker::panel {
namespace tr=transport;
enum class ViewState{Unavailable,Empty,Loading,Ready,Reviewing,CancelPending,Canceled,RefreshRequired,Failed};
struct RowView{
    std::wstring path,label,presence,accessibleName;bool directory{},checked{},inherited{},checkEnabled{},browseEnabled{},wrap{true};
};
struct Summary{PresenceCounts files,directories;};
struct View{
    ViewState state{ViewState::Unavailable};std::wstring title,notice,status,pageLabel,selectionLabel,selectionMore;
    std::vector<std::wstring> breadcrumbLabels,breadcrumbPaths,selectedPaths;std::vector<RowView> rows;
    std::optional<Summary> summary;std::optional<Context> observation;
    bool visible{},canRefresh{},canFirst{},canNext{},canPreview{},canCancel{},canClear{},nameCipherActive{},nameCipherError{};
    transparent_name_crypt::Mode nameCipherMode{transparent_name_crypt::Mode::Auto};
    std::wstring nameCipherStatus;
};
// Pure action identity/focus contract. The host may restore focus only within its
// current rendered panel, after a same-context accepted row or known fallback.
enum class FocusKind{Refresh,First,Next,Clear,Preview,Cancel,Breadcrumb,IncludeFolder,OpenFolder};
struct FocusAnchor{FocusKind kind{FocusKind::Refresh};std::wstring path;std::optional<Context> observation;};
inline std::optional<std::wstring> action_path_id(std::wstring_view prefix,std::wstring_view path){
    if(path.empty())return prefix==L"ManagedReviewBreadcrumb"?std::optional<std::wstring>(L"ManagedReviewBreadcrumbRoot"):std::nullopt;
    if(!logical_path(path))return std::nullopt;auto bytes=utf8(path);if(!bytes)return std::nullopt;auto digest=proof::sha256(*bytes);if(!digest)return std::nullopt;
    return std::wstring(prefix)+L"-"+std::wstring(digest->begin(),digest->end());
}
inline std::optional<std::wstring> focus_target_id(View const& v,FocusAnchor const& anchor){
    if(!v.visible)return std::nullopt;
    switch(anchor.kind){
        case FocusKind::Refresh:if(v.canRefresh)return L"ManagedReviewRefresh";break;
        case FocusKind::First:if(v.canFirst)return L"ManagedReviewFirst";break;
        case FocusKind::Next:if(v.canNext)return L"ManagedReviewMore";break;
        case FocusKind::Clear:if(v.canClear)return L"ManagedReviewClear";break;
        case FocusKind::Preview:if(v.canPreview)return L"ManagedReviewPreview";break;
        case FocusKind::Cancel:if(v.canCancel)return L"ManagedReviewCancel";break;
        case FocusKind::Breadcrumb:
            if(v.state==ViewState::Ready&&anchor.observation&&anchor.observation==v.observation&&std::find(v.breadcrumbPaths.begin(),v.breadcrumbPaths.end(),anchor.path)!=v.breadcrumbPaths.end()){
                if(auto id=action_path_id(L"ManagedReviewBreadcrumb",anchor.path))return id;
            }break;
        case FocusKind::IncludeFolder:case FocusKind::OpenFolder:
            if(v.state==ViewState::Ready&&anchor.observation&&anchor.observation==v.observation){
                auto row=std::find_if(v.rows.begin(),v.rows.end(),[&](auto const& r){return r.directory&&r.path==anchor.path;});
                bool include=anchor.kind==FocusKind::IncludeFolder;
                if(row!=v.rows.end()&&(include?row->checkEnabled:row->browseEnabled))if(auto id=action_path_id(include?L"ManagedReviewIncludeFolder":L"ManagedReviewOpenFolder",row->path))return id;
            }break;
    }
    if(v.canCancel)return L"ManagedReviewCancel";if(v.canRefresh)return L"ManagedReviewRefresh";return std::nullopt;
}
// Persistent draft choices may be off-page. Preserve exact display paths and
// count, never expose canonical keys; bound visible preview (not the draft).
inline std::vector<std::wstring> selected_display_paths(std::vector<proof::Choice> const& choices){
    constexpr std::size_t maxRows=16,maxUnits=32768;std::size_t units=0;std::vector<std::wstring> out;
    for(auto const& choice:choices){if(out.size()==maxRows||choice.display.size()>maxUnits-units)break;units+=choice.display.size();out.push_back(choice.display);}
    return out;
}
// ProofSession::choose rejects additions at 4096; existing explicit choices remain removable.
inline bool draft_check_enabled(bool directory,bool editable,bool inherited,bool explicitSelected,std::size_t count){return directory&&editable&&!inherited&&(explicitSelected||count<4096);}
struct Pending{std::uint64_t token{};proof::ProofRequest request;bool canceled{};};
class Model{
    std::shared_ptr<tr::InheritanceGate> inheritance_;std::shared_ptr<tr::CompanionAdmission> companion_;
    proof::ProofSession session_;std::optional<Pending> pending_;std::optional<Summary> summary_;
    bool chinese_{};std::uint64_t sequence_{};ViewState state_{ViewState::Unavailable};
    std::optional<transparent_name_crypt::NameCipher> nameCipher_;
    transparent_name_crypt::Mode nameCipherMode_{transparent_name_crypt::Mode::Auto};
    bool nameCipherError_{};
    bool qualified()const{return inheritance_&&companion_&&inheritance_->qualified()&&companion_->qualified();}
    std::wstring t(wchar_t const* en,wchar_t const* zh)const{return chinese_?zh:en;}
    std::optional<Pending> begin(std::optional<proof::ProofRequest> request){
        if(!qualified()||pending_||!request||sequence_==UINT64_MAX||!proof::request_valid(*request))return std::nullopt;
        summary_.reset();pending_=Pending{++sequence_,std::move(*request),false};
        state_=pending_->request.operation==Operation::Tree?ViewState::Loading:ViewState::Reviewing;
        return pending_;
    }
    bool editable()const{return qualified()&&!pending_&&state_==ViewState::Ready&&session_.state()==State::Ready;}
    static bool natural(tr::ChildIdentity const& c){return c.pid&&c.birth&&c.exact&&c.resumed&&c.natural&&c.completePipes&&c.unforced;}
    static bool accepted(tr::TransactionResult const& r){
        if(r.completion!=Completion::Accepted||r.status!=L"read-only-query-complete"||r.children.size()!=3)return false;
        for(std::size_t i=0;i<3;++i){auto const& c=r.children[i];if(!natural(c)||c.exitCode)return false;
            for(std::size_t j=0;j<i;++j)if(c.pid==r.children[j].pid&&c.birth==r.children[j].birth)return false;}
        return true;
    }
 public:
    Model(std::shared_ptr<tr::InheritanceGate> inheritance,std::shared_ptr<tr::CompanionAdmission> companion,bool chinese):
        inheritance_(std::move(inheritance)),companion_(std::move(companion)),chinese_(chinese),state_(qualified()?ViewState::Empty:ViewState::Unavailable){}
    Model(Model const&)=delete;Model& operator=(Model const&)=delete;
    auto const& pending()const{return pending_;}
    std::optional<Pending> refresh(std::uint32_t size=128){
        if(!qualified()||pending_)return std::nullopt;
        session_.refresh();return begin(session_.root(size));
    }
    std::optional<Pending> child(std::wstring_view path,std::uint32_t size=128){return editable()?begin(session_.child(path,size)):std::nullopt;}
    std::optional<Pending> ancestor(std::size_t index,std::uint32_t size=128){return editable()?begin(session_.ancestor(index,size)):std::nullopt;}
    std::optional<Pending> first(std::uint32_t size=128){return editable()&&session_.current_offset()>0?begin(session_.ancestor(session_.breadcrumbs().size(),size)):std::nullopt;}
    std::optional<Pending> next(std::uint32_t size=128){return editable()?begin(session_.next(size)):std::nullopt;}
    bool choose(std::wstring_view path,bool checked){
        if(!editable())return false;
        auto const& rows=session_.visible();if(std::none_of(rows.begin(),rows.end(),[&](auto const& r){return r.display.path==path&&r.display.kind==Kind::Directory;}))return false;
        bool ok=checked?session_.choose(path):session_.unchoose(path);if(ok)summary_.reset();return ok;
    }
    bool clear(){if(!editable())return false;session_.clear_choices();summary_.reset();return true;}
    bool set_name_cipher(std::wstring_view password,std::wstring_view salt={},transparent_name_crypt::Mode mode=transparent_name_crypt::Mode::Auto){
        nameCipherMode_=mode;
        if(nameCipher_){nameCipher_->clear();nameCipher_.reset();}
        nameCipherError_=false;
        if(password.empty()){
            if(!salt.empty())nameCipherError_=true;
            return false;
        }
        nameCipher_=transparent_name_crypt::NameCipher::derive(password,salt,mode);
        if(!nameCipher_.has_value())nameCipherError_=true;
        return nameCipher_.has_value();
    }
    void set_name_cipher_error()noexcept{
        if(nameCipher_){nameCipher_->clear();nameCipher_.reset();}
        nameCipherError_=true;
    }
    void clear_name_cipher()noexcept{if(nameCipher_){nameCipher_->clear();nameCipher_.reset();}nameCipherError_=false;}
    bool name_cipher_active()const noexcept{return nameCipher_.has_value();}
    bool name_cipher_error()const noexcept{return nameCipherError_;}
    std::wstring decrypt_display_path(std::wstring_view p)const{return nameCipher_?nameCipher_->decrypt_path_lossy(p):std::wstring(p);}
    std::wstring decrypt_display_segment(std::wstring_view s)const{return nameCipher_?nameCipher_->decrypt_segment_lossy(s):std::wstring(s);}
    // A real content attempt invalidates its old tree/inventory proof even
    // after a held terminal. Do not silently refresh or preserve stale draft.
    bool invalidate_after_content_operation(){if(pending_)return false;session_.refresh();summary_.reset();state_=ViewState::RefreshRequired;return true;}
    std::optional<Pending> review(){return editable()?begin(proof::json::make_preview(session_)):std::nullopt;}
    // Exact issued current proof draft for the separately qualified active settings owner; no mutation.
    std::optional<proof::ProofRequest> active_draft()const{return editable()?proof::json::make_preview(session_):std::nullopt;}
    // Future adapter must call actual retained profile-owned Controller.cancel
    // and only consume its returned terminal result, never fabricate one.
    bool cancel(){if(!pending_||pending_->canceled)return false;pending_->canceled=true;state_=ViewState::CancelPending;summary_.reset();return true;}
    // Called only after Controller.take() returns (natural child terminal and
    // complete drain or explicit failure). Unknown/nonterminal means no call.
    // Token protects against stale dialogs. No launch/retry occurs here.
    bool observe(std::uint64_t token,tr::TransactionResult const& result){
        if(!pending_||token!=pending_->token)return false;
        auto current=std::move(*pending_);pending_.reset();
        if(current.canceled){session_.refresh();state_=result.status==L"read-only-result-discarded"&&std::holds_alternative<std::monostate>(result.parsed)?ViewState::Canceled:ViewState::Failed;return true;}
        if(result.completion==Completion::RefreshRequired){session_.refresh();state_=ViewState::RefreshRequired;return true;}
        if(!accepted(result)){session_.failed();state_=ViewState::Failed;return true;}
        Completion done=Completion::Failed;
        if(current.request.operation==Operation::Tree){
            if(auto p=std::get_if<proof::ProofPage>(&result.parsed))done=session_.page(*p,current.request,result.before,result.after);
        }else if(auto p=std::get_if<proof::ProofPreview>(&result.parsed)){
            done=session_.preview(*p,current.request,result.before,result.after);
            if(done==Completion::Accepted)summary_=Summary{p->preview.files,p->preview.explicitDirectories};
        }
        if(done!=Completion::Accepted){session_.refresh();summary_.reset();}
        state_=done==Completion::Accepted?ViewState::Ready:done==Completion::RefreshRequired?ViewState::RefreshRequired:ViewState::Failed;
        return true;
    }
    View view()const{
        View out;out.state=state_;out.visible=qualified();if(!out.visible)return out;
        out.observation=session_.context();out.title=t(L"Review synchronization scope",L"查看同步范围");
        out.notice=t(L"Preview only. Synchronization scope will not change.",L"预览，不会修改同步范围");
        out.canRefresh=!pending_;out.canCancel=pending_&&!pending_->canceled;
        out.canPreview=editable();out.canClear=editable()&&!session_.selected().empty();
        out.canFirst=editable()&&session_.current_offset()>0;out.canNext=editable()&&session_.next().has_value();out.summary=editable()?summary_:std::nullopt;
        out.nameCipherActive=nameCipher_.has_value();out.nameCipherError=nameCipherError_;out.nameCipherMode=nameCipherMode_;
        out.selectedPaths=selected_display_paths(session_.selected());
        if(nameCipher_)for(auto& p:out.selectedPaths)p=nameCipher_->decrypt_path_lossy(p);
        auto total=session_.selected().size();out.selectionLabel=t(L"Draft selected folders: ",L"草稿已选文件夹：")+std::to_wstring(total);
        if(out.selectedPaths.size()<total)out.selectionMore=t(L"Additional draft folders: ",L"另有草稿文件夹：")+std::to_wstring(total-out.selectedPaths.size());
        if(session_.context()&&(state_==ViewState::Ready||pending_)){auto count=session_.visible().size();auto start=session_.current_offset();out.pageLabel=count?t(L"Items ",L"当前条目 ")+std::to_wstring(start+1)+L"–"+std::to_wstring(start+count):t(L"This page is empty.",L"当前页为空。");}
        switch(state_){
            case ViewState::Empty:out.status=t(L"Choose Refresh to browse. Refresh clears draft choices.",L"请选择刷新以浏览。刷新将清除草稿选择。");break;
            case ViewState::Ready:out.status=total>=4096?t(L"Draft limit reached (4096 folders). Remove a choice before adding.",L"草稿已达上限（4096 个文件夹）；请先移除一项再添加。"):session_.selected().empty()?t(L"No draft folders selected. Preview includes nothing.",L"草稿尚未选择文件夹；预览不包含内容。"):t(L"Review draft folders only. Choices are retained across pages.",L"仅预览草稿所选文件夹；翻页保留选择。");break;
            case ViewState::Loading:out.status=t(L"Loading folders…",L"正在加载文件夹…");break;
            case ViewState::Reviewing:out.status=t(L"Preparing preview…",L"正在生成预览…");break;
            case ViewState::CancelPending:out.status=t(L"Cancel requested. Waiting for the current query to finish.",L"已请求取消，正在等待当前查询结束。");break;
            case ViewState::Canceled:out.status=t(L"Query canceled; its result was discarded. Refresh to continue.",L"查询已取消，结果已丢弃。请刷新以继续。");break;
            case ViewState::RefreshRequired:out.status=t(L"Folder inventory changed. Refresh and review again.",L"文件夹状态已变化，请刷新后重新检查。");break;
            case ViewState::Failed:out.status=t(L"Unable to read this scope. Refresh to try again.",L"无法读取范围，请刷新后重试。");break;
            default:break;
        }
        out.breadcrumbLabels.push_back(t(L"Workspace",L"工作区"));out.breadcrumbPaths.push_back(L"");
        std::size_t decryptedDirs=0,totalDirs=0;
        if(state_==ViewState::Ready||pending_){
            for(auto const& c:session_.breadcrumbs()){
                auto leaf=c.display.substr(c.display.find_last_of(L'/')==c.display.npos?0:c.display.find_last_of(L'/')+1);
                out.breadcrumbLabels.push_back(decrypt_display_segment(leaf));out.breadcrumbPaths.push_back(c.display);
            }
            for(auto const& row:session_.visible()){
                auto const& d=row.display;bool dir=d.kind==Kind::Directory;
                bool selected=std::any_of(session_.selected().begin(),session_.selected().end(),[&](auto const& c){return c.key==row.key;});
                bool inherited=std::any_of(session_.selected().begin(),session_.selected().end(),[&](auto const& c){return c.key!=row.key&&covers(c.key,row.key);});
                auto presence=d.presence==Presence::Local?t(L"Local",L"本地"):d.presence==Presence::Remote?t(L"Remote",L"远端"):t(L"Both",L"两端");
                auto status=inherited?presence+t(L" · Included by ancestor",L" · 继承包含"):presence;
                auto shownLabel=dir?decrypt_display_segment(d.label):d.label;
                auto shownPath=dir?decrypt_display_path(d.path):d.path;
                if(dir){++totalDirs;if(shownLabel!=d.label)++decryptedDirs;}
                out.rows.push_back({d.path,shownLabel,status,shownPath+L" · "+status,dir,selected||inherited,inherited,draft_check_enabled(dir,editable(),inherited,selected,total),dir&&editable(),true});
            }
        }
        out.nameCipherStatus=nameCipher_
            ?(t(L"Decryption key active: ",L"已应用解密密钥：本页已解密 ")+std::to_wstring(decryptedDirs)+L" / "+std::to_wstring(totalDirs)+t(L" folder(s) on this page; unmatched folders shown as-is.",L" 个文件夹；未加密或未匹配名称原样显示。"))
            :nameCipherError_
                ?t(L"Could not apply decryption key. Enter a valid decryption key and try again.",L"无法应用解密密钥。请检查并输入有效的解密密钥后重试。")
                :t(L"No decryption key applied. Folder names are shown as-is.",L"未提供解密密钥，文件夹名称按原样显示。");
        return out;
    }
};
}
