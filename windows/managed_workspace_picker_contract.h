#pragma once
// Read-only Managed workspace picker model/transport receipt contract.
// No process creation, profile mutation, active scope or credential access.
#include <algorithm>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>
#include <utility>
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
namespace managed_workspace_picker {
inline constexpr std::size_t max_input=1024u*1024u, max_output=1024u*1024u, max_error=64u*1024u;
inline constexpr std::uint64_t max_generation=9007199254740991ull;
inline constexpr std::uint32_t page_max=256, offset_max=16384;
struct Context {
    std::uint64_t generation{};
    std::wstring profileScope, localInventory;
    bool operator==(Context const&) const=default;
};
inline bool digest(std::wstring_view s) {
    return s.size()==64 && std::all_of(s.begin(),s.end(),[](wchar_t x){return (x>=L'0'&&x<=L'9')||(x>=L'a'&&x<=L'f');});
}
inline bool valid(Context const& c) {
    return c.generation>0&&c.generation<=max_generation&&digest(c.profileScope)&&digest(c.localInventory);
}
// Backend retains full path validation; native handoff disallows observably
// malformed names. Never use these display names as native filesystem paths.
inline bool logical_path(std::wstring_view p,bool root=false) {
    if(p.empty())return root;
    if(p.size()>8192||p.front()==L'/'||p.back()==L'/')return false;
    for(std::size_t i=0;i<p.size();){
        auto end=p.find(L'/',i);if(end==p.npos)end=p.size();auto part=p.substr(i,end-i);
        if(part.empty()||part==L"."||part==L"..")return false;
        for(auto ch:part)if(ch<32||ch==L'\\'||ch==L':'||ch==L'"')return false;
        i=end+1;
    }
    return true;
}
// Native proof intentionally supports ASCII case normalization and names that
// Windows invariant lowercase leaves unchanged outside ASCII. Do not pretend
// Windows implements Rust Unicode full lowercase; unsupported cases HOLD.
inline std::optional<std::wstring> normalized_choice(std::wstring_view p){
    if(!logical_path(p)||p.find(static_cast<wchar_t>(0x0130))!=p.npos)return std::nullopt;
    std::wstring expected(p);for(auto& ch:expected)if(ch>=L'A'&&ch<=L'Z')ch=static_cast<wchar_t>(ch+(L'a'-L'A'));
    auto n=LCMapStringEx(LOCALE_NAME_INVARIANT,LCMAP_LOWERCASE,p.data(),static_cast<int>(p.size()),nullptr,0,nullptr,nullptr,0);
    if(n<=0||n>8192)return std::nullopt;
    std::wstring observed(static_cast<std::size_t>(n),L'\0');
    if(LCMapStringEx(LOCALE_NAME_INVARIANT,LCMAP_LOWERCASE,p.data(),static_cast<int>(p.size()),observed.data(),n,nullptr,nullptr,0)!=n||observed!=expected)return std::nullopt;
    return expected;
}
inline bool covers(std::wstring_view parent,std::wstring_view path){
    return parent==path||(path.starts_with(parent)&&path.size()>parent.size()&&path[parent.size()]==L'/');
}
inline std::optional<std::string> utf8(std::wstring_view s){
    auto n=WideCharToMultiByte(CP_UTF8,WC_ERR_INVALID_CHARS,s.data(),static_cast<int>(s.size()),nullptr,0,nullptr,nullptr);
    if(n<=0||n>8192)return std::nullopt;
    std::string bytes(static_cast<std::size_t>(n),'\0');
    if(WideCharToMultiByte(CP_UTF8,WC_ERR_INVALID_CHARS,s.data(),static_cast<int>(s.size()),bytes.data(),n,nullptr,nullptr)!=n)return std::nullopt;
    return bytes;
}
inline std::optional<std::vector<std::wstring>> canonical_only(std::vector<std::wstring> const& roots){
    if(roots.size()>4096)return std::nullopt;
    // Rust orders strings by UTF-8 bytes (not UTF-16 surrogate order).
    std::vector<std::pair<std::string,std::wstring>> sorted;std::size_t rawBytes=0,foldedBytes=0;
    for(auto const& p:roots){
        auto raw=utf8(p);auto normalized=normalized_choice(p);if(!raw||!normalized)return std::nullopt;
        auto folded=utf8(*normalized);if(!folded||raw->size()>max_input-rawBytes||folded->size()>max_input-foldedBytes)return std::nullopt;
        rawBytes+=raw->size();foldedBytes+=folded->size();sorted.emplace_back(std::move(*folded),std::move(*normalized));
    }
    std::sort(sorted.begin(),sorted.end(),[](auto const& a,auto const& b){return a.first<b.first;});
    std::vector<std::wstring> reduced;
    for(auto& p:sorted)if(std::none_of(reduced.begin(),reduced.end(),[&](auto const& r){return covers(r,p.second);}))reduced.push_back(std::move(p.second));
    return reduced;
}
inline bool case_alias(std::wstring_view a,std::wstring_view b){
    if(a==b)return true;
    // Ordinal case-insensitive is an additional conservative alias check.
    if(CompareStringOrdinal(a.data(),static_cast<int>(a.size()),b.data(),static_cast<int>(b.size()),TRUE)==CSTR_EQUAL)return true;
    auto fa=normalized_choice(a),fb=normalized_choice(b);return fa&&fb&&*fa==*fb;
}
enum class Kind { Directory, File };
enum class Presence { Local, Remote, Both };
struct Row {
    std::wstring path,label; Kind kind{}; Presence presence{};
    bool localExplicit{},remoteExplicit{},hasChildren{};
};
struct Page {
    Context context;std::wstring parent;std::vector<Row> rows;
    std::optional<std::uint32_t> nextOffset;
    bool selectionCommit{},syncedOrDeleted{};
};
struct Counts{std::uint32_t included{},traverseOnly{},excluded{};};
struct PresenceCounts{Counts local,remote,both;};
struct Preview {
    Context context;PresenceCounts files,explicitDirectories;
    std::vector<std::wstring> canonicalRoots;
    bool selectionCommit{},syncedOrDeleted{};
};
// A qualified List receipt before/after the dedicated read-only command is
// required. These observations are not an atomic transaction or a write grant.
struct ContentConfiguration{
    bool contentCrypt{};std::wstring compression;
    bool operator==(ContentConfiguration const&)const=default;
};
inline bool content_configuration_valid(ContentConfiguration const& c){return c.compression==L"raw"||c.compression==L"gzip"||c.compression==L"zstd";}
struct BoundList {
    std::wstring repositoryId,profileToken;std::uint64_t generation{};
    bool qualified{};std::optional<ContentConfiguration> contentConfiguration;
};
inline bool list_pair(BoundList const& before,BoundList const& after,Context const& c) {
    return before.qualified&&after.qualified&&digest(before.repositoryId)&&before.repositoryId==after.repositoryId
        &&!before.profileToken.empty()&&before.profileToken==after.profileToken
        &&before.contentConfiguration==after.contentConfiguration&&(!before.contentConfiguration||content_configuration_valid(*before.contentConfiguration))
        &&valid(c)&&before.generation==c.generation&&after.generation==c.generation;
}
enum class Operation { Tree, Preview };
enum class State { Empty, Ready, RefreshRequired };
enum class Completion { Accepted, RefreshRequired, Failed };
struct Request {
    Operation operation{};std::wstring parent;std::optional<Context> context;
    std::uint32_t offset{},pageSize{128};std::string stdinJson;std::vector<std::wstring> expectedRoots;
};
inline bool request_valid(Request const& r) {
    if(r.context&&!valid(*r.context))return false;
    if(r.operation==Operation::Tree)
        return logical_path(r.parent,true)&&r.stdinJson.empty()&&r.expectedRoots.empty()&&r.offset<=offset_max&&r.pageSize>0&&r.pageSize<=page_max&&(!r.offset||r.context.has_value());
    auto normalized=canonical_only(r.expectedRoots);return r.context.has_value()&&r.parent.empty()&&!r.offset&&!r.stdinJson.empty()&&r.stdinJson.size()<=max_input&&normalized&&*normalized==r.expectedRoots;
}
// No arbitrary CLI verb is accepted. Caller must append the fixed managed-local
// state path through the existing qualified record, never user-supplied argv.
inline std::optional<std::vector<std::wstring>> arguments(Request const& r) {
    if(!request_valid(r))return std::nullopt;
    if(r.operation==Operation::Preview)return std::vector<std::wstring>{L"workspace-selection-preview"};
    std::vector<std::wstring> a{L"workspace-selection-tree",L"--parent",r.parent,L"--offset",std::to_wstring(r.offset),L"--page-size",std::to_wstring(r.pageSize)};
    if(r.context){auto const& c=*r.context;a.insert(a.end(),{L"--generation",std::to_wstring(c.generation),L"--profile-scope",c.profileScope,L"--local-inventory",c.localInventory});}
    return a;
}
struct TransportReceipt {
    std::size_t stdinBytes{},stdoutBytes{},stderrBytes{};
    std::uint32_t exitCode{};
    bool exactOwnChild{},naturalTerminal{},stdinEof{},stdoutEof{},stderrEof{},forced{};
};
inline bool transport_accept(Request const& r,TransportReceipt const& x) {
    return request_valid(r)&&x.exactOwnChild&&x.naturalTerminal&&!x.forced&&x.stdinEof&&x.stdoutEof&&x.stderrEof
      &&x.stdinBytes==r.stdinJson.size()&&x.stdinBytes<=max_input&&x.stdoutBytes>0&&x.stdoutBytes<=max_output&&x.stderrBytes==0&&x.exitCode==0;
}
// A rejected child must never be interpreted as success; only exact known
// stale context diagnostic maps to refresh, not arbitrary error output.
inline bool transport_stale(Request const& r,TransportReceipt const& x,std::string_view error) {
    if(!request_valid(r)||!x.exactOwnChild||!x.naturalTerminal||x.forced||!x.stdinEof||!x.stdoutEof||!x.stderrEof
       ||x.stdinBytes!=r.stdinJson.size()||x.stdoutBytes!=0||x.stderrBytes!=error.size()||x.stderrBytes>max_error||x.exitCode==0)return false;
    if(error.ends_with("\r\n"))error.remove_suffix(2);else if(error.ends_with("\n"))error.remove_suffix(1);
    return error=="Error: managed workspace catalog or inventory changed"||error=="Error: managed workspace draft context changed; review again"||error=="Error: managed workspace inventory changed"||error=="Error: managed workspace catalog changed";
}
// The transport owns the actual handle and pipes; this model prevents a new
// request while the prior owned child is live or its terminal/drain uncertain.
// Cancellation/deadline only invalidate observation, never imply stopped.
enum class ChildObservation{Held,Accepted,RefreshRequired,Failed,Discarded};
class OwnedChildGate {
    std::uint64_t token_{},lastToken_{};std::optional<Request> request_;bool invalidated_=false;
 public:
    bool busy()const{return request_.has_value();}
    bool begin(std::uint64_t token,Request request){
        if(!token||token<=lastToken_||busy()||!request_valid(request))return false;
        token_=token;lastToken_=token;request_=std::move(request);invalidated_=false;return true;
    }
    bool invalidate(std::uint64_t token){
        if(!busy()||token!=token_)return false;
        invalidated_=true;return true;
    }
    ChildObservation observe(std::uint64_t token,TransportReceipt const& receipt,std::string_view error={}){
        if(!busy()||token!=token_||!receipt.exactOwnChild||!receipt.naturalTerminal||receipt.forced||!receipt.stdinEof||!receipt.stdoutEof||!receipt.stderrEof)return ChildObservation::Held;
        auto outcome=invalidated_?ChildObservation::Discarded:
          transport_accept(*request_,receipt)?ChildObservation::Accepted:
          transport_stale(*request_,receipt,error)?ChildObservation::RefreshRequired:ChildObservation::Failed;
        request_.reset();token_=0;invalidated_=false;return outcome;
    }
};
inline std::size_t depth(std::wstring_view p){return p.empty()?0:1+std::count(p.begin(),p.end(),L'/');}
inline bool row_valid(Row const& r,std::wstring_view parent){
    if(!normalized_choice(r.path)||!logical_path(r.label)||r.label.find(L'/')!=r.label.npos||depth(r.path)!=depth(parent)+1)return false;
    auto leaf=r.path.rfind(L'/');if(r.label!=(leaf==r.path.npos?std::wstring_view(r.path):std::wstring_view(r.path).substr(leaf+1)))return false;
    if(parent.empty()){if(leaf!=r.path.npos)return false;}
    else if(leaf==r.path.npos||std::wstring_view(r.path).substr(0,leaf)!=parent)return false;
    if(r.presence==Presence::Local&&r.remoteExplicit)return false;
    if(r.presence==Presence::Remote&&r.localExplicit)return false;
    if(r.kind==Kind::File){
        if(r.hasChildren)return false;
        if(r.localExplicit!=(r.presence!=Presence::Remote)||r.remoteExplicit!=(r.presence!=Presence::Local))return false;
    }
    return true;
}
inline bool page_valid(Page const& p,Request const& r) {
    if(!request_valid(r)||r.operation!=Operation::Tree||!valid(p.context)||p.parent!=r.parent||p.selectionCommit||p.syncedOrDeleted||p.rows.size()>r.pageSize)return false;
    if(r.context&&*r.context!=p.context)return false;
    if(p.nextOffset&&(!p.rows.size()||*p.nextOffset!=r.offset+p.rows.size()||*p.nextOffset>offset_max))return false;
    for(std::size_t i=0;i<p.rows.size();++i){
        if(!row_valid(p.rows[i],p.parent))return false;
        for(std::size_t j=0;j<i;++j)if(case_alias(p.rows[i].path,p.rows[j].path))return false;
    }
    return true;
}
inline std::uint64_t total(Counts const& c){return std::uint64_t(c.included)+c.traverseOnly+c.excluded;}
inline bool counts_valid(PresenceCounts const& c,bool files) {
    if(files&&(c.local.traverseOnly||c.remote.traverseOnly||c.both.traverseOnly))return false;
    return total(c.local)+total(c.remote)+total(c.both)<=offset_max;
}
inline bool preview_valid(Preview const& p,Request const& r) {
    return request_valid(r)&&r.operation==Operation::Preview&&r.context&&valid(p.context)&&*r.context==p.context
      &&!p.selectionCommit&&!p.syncedOrDeleted&&p.canonicalRoots==r.expectedRoots&&counts_valid(p.files,true)&&counts_valid(p.explicitDirectories,false);
}
class Session {
    State state_=State::Empty;std::optional<Context> context_;
    std::vector<std::wstring> selected_;std::vector<Row> visible_;std::wstring repository_,profileToken_;
    bool same_session(BoundList const& b)const{return !context_||(repository_==b.repositoryId&&profileToken_==b.profileToken);}
 public:
    State state()const{return state_;}std::optional<Context> const& context()const{return context_;}
    std::vector<std::wstring> const& selected()const{return selected_;}
    void clear(){state_=State::Empty;context_.reset();selected_.clear();visible_.clear();repository_.clear();profileToken_.clear();}
    Completion refresh(){state_=State::RefreshRequired;context_.reset();selected_.clear();visible_.clear();repository_.clear();profileToken_.clear();return Completion::RefreshRequired;}
    Completion failed(){refresh();return Completion::Failed;}
    Completion page(Page const& page,Request const& request,BoundList const& pre,BoundList const& post) {
        if(!list_pair(pre,post,page.context)||!same_session(pre)||(context_&&*context_!=page.context)||(request.context&&*request.context!=page.context))return refresh();
        if(!page_valid(page,request))return failed();
        context_=page.context;repository_=pre.repositoryId;profileToken_=pre.profileToken;visible_=page.rows;state_=State::Ready;return Completion::Accepted;
    }
    bool choose(std::wstring path) {
        if(state_!=State::Ready||!logical_path(path)||selected_.size()>=4096||
            !std::any_of(visible_.begin(),visible_.end(),[&](Row const& row){return row.kind==Kind::Directory&&row.path==path;}))return false;
        if(std::find(selected_.begin(),selected_.end(),path)==selected_.end())selected_.push_back(std::move(path));
        return true;
    }
    Completion preview(Preview const& p,Request const& r,BoundList const& pre,BoundList const& post) {
        if(!context_||*context_!=p.context||!same_session(pre)||!list_pair(pre,post,p.context))return refresh();
        return preview_valid(p,r)?Completion::Accepted:failed();
    }
};
}