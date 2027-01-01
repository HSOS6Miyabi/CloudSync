#pragma once
// Session-local display hints, never authority for an operation. The desktop
// owns the section. Readers use a bounded lookup and never wait for a writer.
#include <windows.h>
#include <algorithm>
#include <cstdint>
#include <map>
#include <mutex>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace cloudsync::shell_decisions {
enum : unsigned { Compression=1, Encryption=2, Split=4, Pack=8, Preview=16, AllProcessors=31 };
struct ProcessorRule {std::wstring path; unsigned mask=0,enabled=0;};
struct Scope {
    std::wstring epoch;
    bool defaultInclude=true,skipDot=false;
    std::vector<std::pair<std::wstring,bool>> roots;
    std::vector<std::wstring> blocked,patterns;
    std::vector<ProcessorRule> processors;
    unsigned available=0,defaults=0;
};
enum HintState : unsigned { Unknown=0, InScope=1, Excluded=2, Outside=3 };
struct State {
    unsigned observed=Unknown;
    bool present=false,conflict=false,included=false,manual=false,rootSelected=false;
    unsigned available=0,enabled=0;
};
inline std::wstring fold(std::wstring path){
    if(path.starts_with(L"\\\\?\\"))path.erase(0,4);
    std::replace(path.begin(),path.end(),L'\\',L'/');
    while(!path.empty()&&path.back()==L'/')path.pop_back();
    if(!path.empty())CharLowerBuffW(path.data(),static_cast<DWORD>(path.size()));
    return path;
}
inline uint64_t hash(std::wstring_view path,uint64_t h=14695981039346656037ULL){
    for(auto ch:path){h^=static_cast<uint16_t>(ch);h*=1099511628211ULL;}
    return h;
}
inline std::wstring section(std::wstring const& profile,std::wstring const& root){
    return L"Local\\CloudSync.Explorer.v4."+std::to_wstring(hash(fold(profile)))+L"."+std::to_wstring(hash(fold(root)));
}
namespace detail {
enum : unsigned { Pending=1, Manual=2, Blocked=4, Chosen=8, Skipped=16 };
struct Record{uint64_t key;unsigned flags,mask,enabled;};
constexpr unsigned maxRules=131072,maxPatternChars=16384,maxHints=32768;
struct Hint{
    uint64_t key;
    unsigned state;
    bool operator==(Hint const&)const=default;
};
struct Data{
    volatile LONG revision;
    unsigned owner,count,defaultInclude,skipDot,available,defaults,patternChars;
    wchar_t patterns[maxPatternChars];
    Record records[maxRules];
    unsigned hintCount;
    Hint hints[maxHints];
};
inline Record lookup(Data const& data,unsigned count,uint64_t key){
    unsigned first=0,last=count;
    while(first<last){
        unsigned mid=first+(last-first)/2;
        if(data.records[mid].key<key)first=mid+1;
        else last=mid;
    }
    if(first<count&&data.records[first].key==key)return data.records[first];
    return {};
}
// Non-recursive wildcard match for display only. Unknown constructs and
// complex patterns are also validated with the full backend rules on invoke.
inline bool glob(std::wstring_view value,std::wstring_view pattern,size_t& budget){
    // Keep the directory wildcard independent from a later leaf wildcard.
    // For **/*.tmp, a failed first leaf must be able to advance to the next
    // component. A directory wildcard may only restart at a '/' boundary.
    constexpr size_t none=std::wstring_view::npos;
    size_t i=0,j=0,star=none,restart=0,tree=none,level=0;
    while(i<value.size()){
        if(!budget)return true;
        --budget;
        if(j<pattern.size()&&pattern[j]==L'*'){
            if((!j||pattern[j-1]==L'/')&&j+1<pattern.size()&&pattern[j+1]==L'*'){
                if(j+2==pattern.size())return true;
                if(pattern[j+2]==L'/'){
                    j+=3;tree=j;
                    level=i;
                    star=none;
                    continue;
                }
            }
            star=++j;restart=i;
        }else if(j<pattern.size()&&((pattern[j]==L'?'&&value[i]!=L'/')||pattern[j]==value[i])){
            if(value[i]==L'/')star=none;
            ++i;++j;
        }else if(star!=none&&restart<value.size()&&value[restart]!=L'/'){
            j=star;i=++restart;
        }else if(tree!=none){
            while(level<value.size()&&value[level]!=L'/'){
                if(!budget)return true;
                --budget;++level;
            }
            if(level==value.size())return false;
            i=++level;j=tree;star=none;
        }else return false;
    }
    while(j<pattern.size()&&pattern[j]==L'*')++j;
    return j==pattern.size();
}
inline bool pattern_blocked(Data const& data,unsigned chars,std::wstring_view relative,std::wstring_view leaf,size_t& budget){
    if(chars>budget)return true;
    budget-=chars;
    for(unsigned pos=0;pos<chars;){
        unsigned end=pos;
        while(end<chars&&data.patterns[end])++end;
        if(end==chars)return true;
        std::wstring_view pattern(data.patterns+pos,end-pos);
        if(glob(pattern.find(L'/')==pattern.npos?leaf:relative,pattern,budget))return true;
        pos=end+1;
    }
    return false;
}
} // namespace detail

class Publisher{
    HANDLE mapping=nullptr;
    detail::Data* view=nullptr;
    std::wstring name,scopeEpoch;
    std::vector<detail::Hint> hints;
public:
    Publisher()=default;
    Publisher(Publisher const&)=delete;
    Publisher& operator=(Publisher const&)=delete;
    ~Publisher(){clear();}
    void clear() noexcept{
        if(view){InterlockedExchange(&view->revision,0);UnmapViewOfFile(view);view=nullptr;}
        if(mapping){CloseHandle(mapping);mapping=nullptr;}
        name.clear();scopeEpoch.clear();hints.clear();
    }
    // Apply the worker's already classified paths. The bytes are only display
    // hints. An epoch mismatch can never activate a previous selection.
    bool accept_items(std::wstring_view epoch,std::wstring_view wire){
        using namespace detail;
        if(!view||epoch.empty()||epoch!=scopeEpoch||wire.empty()||
           wire.size()%17||wire.size()/17>maxHints)return false;
        std::vector<Hint> batch;
        batch.reserve(wire.size()/17);
        for(size_t i=0;i<wire.size();i+=17){
            unsigned state=wire[i]==L'i'?InScope:wire[i]==L'e'?Excluded:wire[i]==L'o'?Outside:0;
            if(!state)return false;
            uint64_t key=0;
            for(unsigned j=1;j<=16;++j){
                wchar_t c=wire[i+j];
                unsigned n=(c>=L'0'&&c<=L'9')?c-L'0':(c>=L'a'&&c<=L'f')?c-L'a'+10:16;
                if(n>=16)return false;
                key=(key<<4)|n;
            }
            if(!batch.empty()&&key<=batch.back().key)return false;
            batch.push_back({key,state});
        }
        // Each pass may have observed only changed paths. Keep earlier
        // results from the same policy. Pressure evicts old hints only.
        std::vector<Hint> next;
        next.reserve(std::min<size_t>(maxHints,batch.size()+hints.size()));
        auto a=hints.begin(),b=batch.begin();
        while(b!=batch.end()){
            if(a!=hints.end()&&a->key<b->key){
                if(next.size()+static_cast<size_t>(batch.end()-b)<maxHints)next.push_back(*a);
                ++a;
            }else{
                if(a!=hints.end()&&a->key==b->key)++a;
                next.push_back(*b++);
            }
        }
        while(a!=hints.end()&&next.size()<maxHints)next.push_back(*a++);
        if(hints==next)return true;
        hints=std::move(next);
        InterlockedIncrement(&view->revision);
        std::copy(hints.begin(),hints.end(),view->hints);
        view->hintCount=static_cast<unsigned>(hints.size());
        InterlockedIncrement(&view->revision);
        return true;
    }
    bool publish(std::wstring const& profile,std::wstring const& root,
                 std::vector<std::wstring> const& conflicts,std::vector<std::wstring> const& manual={},
                 Scope const& scope={}){
        using namespace detail;
        if(root.empty()||profile.empty()){clear();return false;}
        auto expected=section(profile,root);
        if(name!=expected)clear();
        std::map<uint64_t,Record> rows;
        auto row=[&](std::wstring_view p)->Record&{
            auto key=hash(p);
            auto& r=rows[key];r.key=key;return r;
        };
        for(auto const& path:conflicts){
            auto p=fold(path);
            for(;;){
                auto& r=row(p);
                if(r.flags&Pending)break;
                r.flags|=Pending;
                if(p.empty())break;
                auto slash=p.rfind(L'/');
                p.resize(slash==p.npos?0:slash);
            }
        }
        for(auto const& p:manual)row(fold(p)).flags|=Manual;
        for(auto const& p:scope.blocked)row(fold(p)).flags|=Blocked;
        for(auto const& [p,selected]:scope.roots)row(fold(p)).flags|=selected?Chosen:Skipped;
        for(auto const& rule:scope.processors){
            auto& r=row(fold(rule.path));
            r.mask=rule.mask&AllProcessors;r.enabled=rule.enabled&r.mask;
        }
        std::wstring patterns;
        for(auto const& p:scope.patterns){patterns+=fold(p);patterns.push_back(0);}
        if(rows.size()>maxRules||patterns.size()>maxPatternChars||scope.patterns.size()>128){clear();return false;}
        if(!view){
            mapping=CreateFileMappingW(INVALID_HANDLE_VALUE,nullptr,PAGE_READWRITE,0,sizeof(Data),expected.c_str());
            if(!mapping||GetLastError()==ERROR_ALREADY_EXISTS){clear();return false;}
            view=static_cast<Data*>(MapViewOfFile(mapping,FILE_MAP_WRITE,0,0,sizeof(Data)));
            if(!view){clear();return false;}
            name=expected;
        }
        InterlockedIncrement(&view->revision);
        if(scopeEpoch!=scope.epoch){
            scopeEpoch=scope.epoch;
            hints.clear();
            view->hintCount=0;
        }
        view->owner=GetCurrentProcessId();
        view->defaultInclude=scope.defaultInclude;
        view->skipDot=scope.skipDot;
        view->available=scope.available;
        view->defaults=scope.defaults;
        view->patternChars=static_cast<unsigned>(patterns.size());
        std::copy(patterns.begin(),patterns.end(),view->patterns);
        unsigned count=0;
        for(auto const& kv:rows)view->records[count++]=kv.second;
        view->count=count;
        InterlockedIncrement(&view->revision);
        return true;
    }
};

inline State read_selection(detail::Data const* view,std::wstring const& relative){
    using namespace detail;
    auto path=fold(relative);
    if(path.size()>32767||path.find(L':')!=path.npos||path.starts_with(L'/'))return {};
    LONG before=view->revision;
    MemoryBarrier();
    if(before==0||(before&1))return {};
    const unsigned count=view->count,chars=view->patternChars;
    if(count>maxRules||chars>maxPatternChars)return {};
    auto full=std::wstring_view(path);
    State result;
    auto target=hash(full);
    result.conflict=(lookup(*view,count,target).flags&Pending)!=0;
    auto hints=view->hintCount;
    if(hints>maxHints)return {};
    auto hint=std::lower_bound(view->hints,view->hints+hints,target,
        [](Hint const& row,uint64_t key){return row.key<key;});
    if(hint!=view->hints+hints&&hint->key==target&&hint->state<=Outside)result.observed=hint->state;
    auto enabled=view->defaults;
    bool selected=view->defaultInclude!=0,blocked=false,manual=false;
    if(auto flags=lookup(*view,count,hash(L"")).flags;flags&(Chosen|Skipped))selected=(flags&Chosen)!=0;
    // Bound the entire query, not one allowance per glob and ancestor.
    size_t budget=65536,levels=0;
    auto key=hash(L"");
    for(size_t start=0;start<path.size();){
        if(++levels>256)return {};
        auto end=path.find(L'/',start);
        if(end==path.npos)end=path.size();
        auto leaf=full.substr(start,end-start),prefix=full.substr(0,end);
        if(leaf.empty()||leaf==L"."||leaf==L".."||leaf==L".cloudsync-work")return {};
        if(start)key=hash(L"/",key);
        key=hash(leaf,key);
        auto row=lookup(*view,count,key);
        if(row.flags&Chosen)selected=true;
        if(row.flags&Skipped)selected=false;
        if(!blocked&&((view->skipDot&&leaf.front()==L'.')||(row.flags&Blocked)||
            (result.observed==Unknown&&pattern_blocked(*view,chars,prefix,leaf,budget))))blocked=true;
        if(row.flags&Manual){
            if(end==path.size())manual=true;
            else blocked=true;
        }
        enabled=(enabled&~row.mask)|row.enabled;
        start=end+1;
    }
    if(result.observed==Outside)blocked=true;
    if(result.observed==Excluded&&!manual)blocked=true;
    result.present=true;
    result.rootSelected=path.empty()&&selected;
    result.included=selected&&!blocked&&!manual&&!path.empty();
    result.manual=selected&&!blocked&&manual;
    if(result.included||result.rootSelected){
        result.available=view->available&AllProcessors;
        result.enabled=enabled&result.available;
    }
    MemoryBarrier();
    return view->revision==before?result:State{};
}

// A single cascading menu owns one reader. UI callbacks use a try-lock and
// never queue behind another Explorer thread. A changed revision invalidates
// every verb together, even if the selection and the menu stay open.
class Reader{
    std::mutex mutex;
    detail::Data const* view=nullptr;
    std::wstring lastProfile,lastRoot,lastRelative;
    LONG revision=0;
    ULONGLONG opened=0;
    State cached{};
    void close() noexcept{
        if(view)UnmapViewOfFile(view);
        view=nullptr;revision=0;
    }
public:
    ~Reader(){close();}
    State get(std::wstring const& profile,std::wstring const& root,std::wstring const& relative){
        std::unique_lock lock(mutex,std::try_to_lock);
        if(!lock.owns_lock())return {};
        auto now=GetTickCount64();
        if(view&&(profile!=lastProfile||root!=lastRoot||!view->revision||now-opened>300))close();
        if(!view){
            auto handle=OpenFileMappingW(FILE_MAP_READ,FALSE,section(profile,root).c_str());
            if(!handle)return {};
            view=static_cast<detail::Data const*>(MapViewOfFile(handle,FILE_MAP_READ,0,0,sizeof(detail::Data)));
            CloseHandle(handle);
            if(!view)return {};
            lastProfile=profile;lastRoot=root;opened=now;
        }
        LONG before=view->revision;
        if(!before||(before&1))return {};
        MemoryBarrier();
        if(before==revision&&lastRelative==relative)return cached;
        auto next=read_selection(view,relative);
        MemoryBarrier();
        if(view->revision!=before)return {};
        lastRelative=relative;cached=next;revision=before;
        return cached;
    }
};

inline State query(std::wstring const& profile,std::wstring const& root,std::wstring const& relative){
    return Reader{}.get(profile,root,relative);
}
} // namespace cloudsync::shell_decisions
