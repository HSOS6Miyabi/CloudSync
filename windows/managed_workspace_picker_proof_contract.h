#pragma once
// Versioned authoritative backend-canonical observation contract. Separate
// from the conservative old picker route; no native Unicode folding guesses.
#include "managed_workspace_picker_contract.h"
#include <bcrypt.h>
#include <set>
#pragma comment(lib,"bcrypt.lib")
namespace managed_workspace_picker::proof {
struct CanonicalRow {Row display;std::wstring key;};
struct ProofPage {
    Context context;
    std::wstring parent,canonicalParent;
    std::vector<CanonicalRow> rows;
    std::optional<std::uint32_t> nextOffset;
    bool selectionCommit{},syncedOrDeleted{};
};
struct Choice {std::wstring display,key;bool operator==(Choice const&)const=default;};
struct ProofRequest {
    Operation operation{};
    std::optional<Context> context;
    std::wstring parent,canonicalParent;
    std::uint32_t offset{},pageSize{128};
    std::string stdinJson,submittedSha256;
    std::vector<Choice> choices;
    std::vector<std::wstring> expectedRoots;
};
struct ProofPreview {Preview preview;std::string submittedSha256;};
inline std::optional<std::string> key_utf8(std::wstring_view s,bool root=false){
    if(s.empty())return root?std::optional<std::string>(std::string{}):std::nullopt;
    // Full lowercase can expand an original UTF-8 path. Keep the proof
    // bounded without mapping the key via a native filesystem API.
    if(s.size()>16384||s.front()==L'/'||s.back()==L'/')return std::nullopt;
    for(std::size_t i=0;i<s.size();){
        auto end=s.find(L'/',i);if(end==s.npos)end=s.size();auto part=s.substr(i,end-i);
        if(part.empty()||part==L"."||part==L"..")return std::nullopt;
        for(auto ch:part)if(ch<32||ch==L'\\'||ch==L':'||ch==L'"')return std::nullopt;
        i=end+1;
    }
    auto n=WideCharToMultiByte(CP_UTF8,WC_ERR_INVALID_CHARS,s.data(),static_cast<int>(s.size()),nullptr,0,nullptr,nullptr);
    if(n<=0||n>32768)return std::nullopt;
    std::string bytes(static_cast<std::size_t>(n),'\0');
    if(WideCharToMultiByte(CP_UTF8,WC_ERR_INVALID_CHARS,s.data(),static_cast<int>(s.size()),bytes.data(),n,nullptr,nullptr)!=n)return std::nullopt;
    return bytes;
}
inline std::optional<std::vector<std::wstring>> canonical_roots(std::vector<Choice> const& choices){
    if(choices.size()>4096)return std::nullopt;
    std::vector<std::pair<std::string,std::wstring>> sorted;std::size_t rawBytes=0,keyBytes=0;
    for(auto const& c:choices){
        if(!logical_path(c.display)||depth(c.display)!=depth(c.key))return std::nullopt;
        auto raw=utf8(c.display);auto key=key_utf8(c.key);
        if(!raw||!key||raw->size()>max_input-rawBytes||key->size()>max_input-keyBytes)return std::nullopt;
        rawBytes+=raw->size();keyBytes+=key->size();sorted.emplace_back(std::move(*key),c.key);
    }
    std::sort(sorted.begin(),sorted.end(),[](auto const& a,auto const& b){return a.first<b.first;});
    std::vector<std::wstring> reduced;
    for(auto& p:sorted)if(std::none_of(reduced.begin(),reduced.end(),[&](auto const& old){return covers(old,p.second);}))reduced.emplace_back(std::move(p.second));
    return reduced;
}
inline std::optional<std::string> sha256(std::string_view raw){
    if(raw.size()>max_input)return std::nullopt;
    BCRYPT_ALG_HANDLE algorithm{};
    if(BCryptOpenAlgorithmProvider(&algorithm,BCRYPT_SHA256_ALGORITHM,nullptr,0)<0)return std::nullopt;
    struct Close{BCRYPT_ALG_HANDLE value;~Close(){BCryptCloseAlgorithmProvider(value,0);}} close{algorithm};
    unsigned char digestBytes[32]{};
    auto status=BCryptHash(algorithm,nullptr,0,reinterpret_cast<PUCHAR>(const_cast<char*>(raw.data())),static_cast<ULONG>(raw.size()),digestBytes,sizeof(digestBytes));
    if(status<0)return std::nullopt;
    constexpr char hex[]="0123456789abcdef";std::string result;result.reserve(64);
    for(auto v:digestBytes){result.push_back(hex[v>>4]);result.push_back(hex[v&15]);}
    return result;
}
inline bool request_valid(ProofRequest const& r){
    if(r.context&&!valid(*r.context))return false;
    if(r.operation==Operation::Tree){
        return logical_path(r.parent,true)&&key_utf8(r.canonicalParent,true)&&depth(r.parent)==depth(r.canonicalParent)
          &&r.stdinJson.empty()&&r.submittedSha256.empty()&&r.choices.empty()&&r.expectedRoots.empty()
          &&r.offset<=offset_max&&r.pageSize>0&&r.pageSize<=page_max&&((r.parent.empty()&&!r.offset)||r.context.has_value());
    }
    if(!r.context||!r.parent.empty()||!r.canonicalParent.empty()||r.offset||r.stdinJson.empty()||r.stdinJson.size()>max_input)return false;
    auto expected=canonical_roots(r.choices);auto hash=sha256(r.stdinJson);
    return expected&&*expected==r.expectedRoots&&hash&&*hash==r.submittedSha256;
}
inline std::optional<std::vector<std::wstring>> arguments(ProofRequest const& r){
    if(!request_valid(r))return std::nullopt;
    if(r.operation==Operation::Preview)return std::vector<std::wstring>{L"workspace-selection-preview-proof"};
    std::vector<std::wstring> a{L"workspace-selection-tree-proof",L"--parent",r.parent,L"--offset",std::to_wstring(r.offset),L"--page-size",std::to_wstring(r.pageSize)};
    if(r.context){auto const& c=*r.context;a.insert(a.end(),{L"--generation",std::to_wstring(c.generation),L"--profile-scope",c.profileScope,L"--local-inventory",c.localInventory});}
    return a;
}
inline bool terminal(ProofRequest const& r,TransportReceipt const& x){
    return request_valid(r)&&x.exactOwnChild&&x.naturalTerminal&&!x.forced&&x.stdinEof&&x.stdoutEof&&x.stderrEof&&x.stdinBytes==r.stdinJson.size();
}
inline bool transport_accept(ProofRequest const& r,TransportReceipt const& x){
    return terminal(r,x)&&x.exitCode==0&&x.stdoutBytes>0&&x.stdoutBytes<=max_output&&x.stderrBytes==0;
}
inline bool transport_stale(ProofRequest const& r,TransportReceipt const& x,std::string_view error){
    if(!terminal(r,x)||!x.exitCode||x.stdoutBytes||x.stderrBytes!=error.size()||x.stderrBytes>max_error)return false;
    if(error.ends_with("\r\n"))error.remove_suffix(2);else if(error.ends_with("\n"))error.remove_suffix(1);
    return error=="Error: managed workspace catalog or inventory changed"||error=="Error: managed workspace draft context changed; review again"||error=="Error: managed workspace inventory changed"||error=="Error: managed workspace catalog changed";
}
class ProofChildGate{
    std::uint64_t token_{},last_{};std::optional<ProofRequest> pending_;bool invalidated_{};
 public:
    bool busy()const{return pending_.has_value();}
    bool begin(std::uint64_t token,ProofRequest r){if(!token||token<=last_||busy()||!request_valid(r))return false;token_=last_=token;pending_=std::move(r);invalidated_=false;return true;}
    bool invalidate(std::uint64_t token){if(!busy()||token!=token_)return false;invalidated_=true;return true;}
    ChildObservation observe(std::uint64_t token,TransportReceipt const& receipt,std::string_view error={}){
        if(!busy()||token!=token_||!receipt.exactOwnChild||!receipt.naturalTerminal||receipt.forced||!receipt.stdinEof||!receipt.stdoutEof||!receipt.stderrEof)return ChildObservation::Held;
        auto outcome=invalidated_?ChildObservation::Discarded:transport_accept(*pending_,receipt)?ChildObservation::Accepted:transport_stale(*pending_,receipt,error)?ChildObservation::RefreshRequired:ChildObservation::Failed;
        pending_.reset();token_=0;invalidated_=false;return outcome;
    }
};
inline bool proof_row_valid(CanonicalRow const& r,std::wstring_view parent){
    auto const& d=r.display;
    if(!logical_path(d.path)||!logical_path(d.label)||d.label.find(L'/')!=d.label.npos||!key_utf8(r.key)||depth(d.path)!=depth(r.key)||depth(r.key)!=depth(parent)+1)return false;
    auto displayLeaf=d.path.rfind(L'/');if(d.label!=(displayLeaf==d.path.npos?std::wstring_view(d.path):std::wstring_view(d.path).substr(displayLeaf+1)))return false;
    auto keyLeaf=r.key.rfind(L'/');
    if(parent.empty()){if(keyLeaf!=r.key.npos)return false;}
    else if(keyLeaf==r.key.npos||std::wstring_view(r.key).substr(0,keyLeaf)!=parent)return false;
    if(d.presence==Presence::Local&&d.remoteExplicit)return false;
    if(d.presence==Presence::Remote&&d.localExplicit)return false;
    if(d.kind==Kind::File&&(d.hasChildren||d.localExplicit!=(d.presence!=Presence::Remote)||d.remoteExplicit!=(d.presence!=Presence::Local)))return false;
    return true;
}
inline bool page_valid(ProofPage const& p,ProofRequest const& r){
    if(!request_valid(r)||r.operation!=Operation::Tree||!valid(p.context)||p.parent!=r.parent||p.canonicalParent!=r.canonicalParent||p.selectionCommit||p.syncedOrDeleted||p.rows.size()>r.pageSize)return false;
    if(r.context&&*r.context!=p.context)return false;
    if(r.offset&&p.rows.empty())return false;
    if(p.nextOffset&&(p.rows.empty()||*p.nextOffset!=r.offset+p.rows.size()||*p.nextOffset>offset_max))return false;
    for(std::size_t i=0;i<p.rows.size();++i){if(!proof_row_valid(p.rows[i],p.canonicalParent))return false;
       for(std::size_t j=0;j<i;++j)if(p.rows[i].key==p.rows[j].key||p.rows[i].display.path==p.rows[j].display.path)return false;}
    return true;
}
inline bool preview_valid(ProofPreview const& p,ProofRequest const& r){
    auto const& v=p.preview;
    return request_valid(r)&&r.operation==Operation::Preview&&r.context&&valid(v.context)&&v.context==*r.context
      &&p.submittedSha256==r.submittedSha256&&v.canonicalRoots==r.expectedRoots&&!v.selectionCommit&&!v.syncedOrDeleted
      &&counts_valid(v.files,true)&&counts_valid(v.explicitDirectories,false);
}
inline constexpr std::size_t seen_bytes_max=16u*1024u*1024u;
inline bool add_seen_bytes(std::size_t& used,std::size_t count){if(used>seen_bytes_max||count>seen_bytes_max-used)return false;used+=count;return true;}
class ProofSession{
    State state_=State::Empty;std::optional<Context> context_;
    std::wstring repository_,profileToken_,rawParent_,canonicalParent_;
    std::vector<CanonicalRow> visible_;std::vector<Choice> selected_,breadcrumbs_;std::set<std::wstring> seenKeys_,seenDisplays_;std::size_t seenBytes_{};std::uint32_t currentOffset_{};
    std::optional<std::uint32_t> nextOffset_;
    bool same_session(BoundList const& b)const{return !context_||(repository_==b.repositoryId&&profileToken_==b.profileToken);}
    bool issued_page(ProofRequest const& r)const{
        if(r.operation!=Operation::Tree||!request_valid(r))return false;
        if(!context_)return r.parent.empty()&&r.canonicalParent.empty()&&!r.offset&&!r.context;
        if(!r.context||*r.context!=*context_)return false;
        if(r.offset)return nextOffset_&&r.offset==*nextOffset_&&r.parent==rawParent_&&r.canonicalParent==canonicalParent_;
        if(r.parent.empty())return r.canonicalParent.empty();
        if(std::any_of(breadcrumbs_.begin(),breadcrumbs_.end(),[&](auto const& c){return c.display==r.parent&&c.key==r.canonicalParent;}))return true;
        return std::any_of(visible_.begin(),visible_.end(),[&](auto const& row){return row.display.kind==Kind::Directory&&row.display.path==r.parent&&row.key==r.canonicalParent;});
    }
 public:
    State state()const{return state_;}auto const& context()const{return context_;}auto const& selected()const{return selected_;}
    auto const& visible()const{return visible_;}auto const& breadcrumbs()const{return breadcrumbs_;}std::uint32_t current_offset()const{return currentOffset_;}
    Completion refresh(){state_=State::RefreshRequired;context_.reset();repository_.clear();profileToken_.clear();rawParent_.clear();canonicalParent_.clear();visible_.clear();selected_.clear();breadcrumbs_.clear();seenKeys_.clear();seenDisplays_.clear();seenBytes_=0;currentOffset_=0;nextOffset_.reset();return Completion::RefreshRequired;}
    Completion failed(){refresh();return Completion::Failed;}
    ProofRequest root(std::uint32_t size=128)const{ProofRequest r;r.context=context_;r.pageSize=size;return r;}
    std::optional<ProofRequest> child(std::wstring_view display,std::uint32_t size=128)const{
        if(state_!=State::Ready)return std::nullopt;
        for(auto const& row:visible_)if(row.display.kind==Kind::Directory&&row.display.path==display){
           ProofRequest r;r.parent=row.display.path;r.canonicalParent=row.key;r.context=context_;r.pageSize=size;
           if(request_valid(r))return r;return std::nullopt;
        }return std::nullopt;
    }
    std::optional<ProofRequest> ancestor(std::size_t index,std::uint32_t size=128)const{
        if(state_!=State::Ready||index>breadcrumbs_.size())return std::nullopt;
        if(!index)return root(size);
        auto const& c=breadcrumbs_[index-1];ProofRequest r;r.parent=c.display;r.canonicalParent=c.key;r.context=context_;r.pageSize=size;
        return request_valid(r)?std::optional<ProofRequest>(std::move(r)):std::nullopt;
    }
    std::optional<ProofRequest> next(std::uint32_t size=128)const{
        if(state_!=State::Ready||!nextOffset_)return std::nullopt;
        ProofRequest r;r.parent=rawParent_;r.canonicalParent=canonicalParent_;r.context=context_;r.offset=*nextOffset_;r.pageSize=size;
        if(request_valid(r))return r;return std::nullopt;
    }
    Completion page(ProofPage const& p,ProofRequest const& r,BoundList const& pre,BoundList const& post){
        if(!list_pair(pre,post,p.context)||!same_session(pre)||(context_&&*context_!=p.context)||(r.context&&*r.context!=p.context))return refresh();
        if(!issued_page(r)||!page_valid(p,r))return failed();
        // Validate the entire page and aggregate inventory bound before any
        // insertion; do not clone the potentially large previous sets.
        std::size_t bytes=r.offset?seenBytes_:0,count=r.offset?seenKeys_.size():0;
        for(auto const& row:p.rows){
            if(count>=offset_max||(r.offset&&(seenKeys_.contains(row.key)||seenDisplays_.contains(row.display.path))))return failed();
            auto key=key_utf8(row.key);auto raw=utf8(row.display.path);
            if(!key||!raw||!add_seen_bytes(bytes,key->size())||!add_seen_bytes(bytes,raw->size()))return failed();
            ++count;
        }
        try{
            if(!r.offset){
                if(r.parent.empty())breadcrumbs_.clear();
                else{auto it=std::find(breadcrumbs_.begin(),breadcrumbs_.end(),Choice{r.parent,r.canonicalParent});
                    if(it!=breadcrumbs_.end())breadcrumbs_.erase(it+1,breadcrumbs_.end());
                    else{if(breadcrumbs_.size()>=128)return failed();std::size_t trailBytes=0;
                        for(auto const& c:breadcrumbs_){auto a=utf8(c.display),b=key_utf8(c.key);if(!a||!b||!add_seen_bytes(trailBytes,a->size())||!add_seen_bytes(trailBytes,b->size()))return failed();}
                        auto a=utf8(r.parent),b=key_utf8(r.canonicalParent);if(!a||!b||!add_seen_bytes(trailBytes,a->size())||!add_seen_bytes(trailBytes,b->size())||trailBytes>max_input)return failed();
                        breadcrumbs_.push_back({r.parent,r.canonicalParent});}}
                seenKeys_.clear();seenDisplays_.clear();
            }
            for(auto const& row:p.rows){seenKeys_.insert(row.key);seenDisplays_.insert(row.display.path);}
            context_=p.context;repository_=pre.repositoryId;profileToken_=pre.profileToken;rawParent_=p.parent;canonicalParent_=p.canonicalParent;visible_=p.rows;seenBytes_=bytes;currentOffset_=r.offset;nextOffset_=p.nextOffset;state_=State::Ready;
        }catch(...){return failed();}
        return Completion::Accepted;
    }
    bool choose(std::wstring_view display){
        if(state_!=State::Ready||selected_.size()>=4096)return false;
        for(auto const& row:visible_)if(row.display.kind==Kind::Directory&&row.display.path==display){
          if(std::any_of(selected_.begin(),selected_.end(),[&](auto const& c){return covers(c.key,row.key);}))return false;
          selected_.push_back({row.display.path,row.key});
          selected_.erase(std::remove_if(selected_.begin(),selected_.end(),[&](auto const& c){return c.key!=row.key&&covers(row.key,c.key);}),selected_.end());
          return true;
        }return false;
    }
    bool unchoose(std::wstring_view display){
        if(state_!=State::Ready)return false;
        auto row=std::find_if(visible_.begin(),visible_.end(),[&](auto const& r){return r.display.kind==Kind::Directory&&r.display.path==display;});
        if(row==visible_.end())return false;
        auto it=std::find_if(selected_.begin(),selected_.end(),[&](auto const& c){return c.key==row->key;});
        if(it==selected_.end())return false;selected_.erase(it);return true;
    }
    void clear_choices(){if(state_==State::Ready)selected_.clear();}
    Completion preview(ProofPreview const& p,ProofRequest const& r,BoundList const& pre,BoundList const& post){
        if(!context_||*context_!=p.preview.context||!same_session(pre)||!list_pair(pre,post,p.preview.context))return refresh();
        return r.choices==selected_&&preview_valid(p,r)?Completion::Accepted:failed();
    }
};
}