#pragma once
#include <algorithm>
#include <cstdint>
#include <map>
#include <set>
#include <string>
#include <vector>
#include <tuple>
#include <limits>
namespace cs_hydration_folder {
// A folder denominator is the union of requested *logical* file ranges, not
// absolute file offsets or file size for an arbitrary partial hydration.
// Numerator contains only accepted CfExecute intervals. No cached/received
// bytes count. Nothing here authorizes completion or changes a byte of data.
struct Span{uint64_t first,last;};
class Ranges{
    std::vector<Span> spans_;
public:
    bool insert(Span in){
        if(in.first>=in.last)return true;
        auto i=std::lower_bound(spans_.begin(),spans_.end(),in.first,[](Span x,uint64_t p){return x.last<p;});
        auto end=i;while(end!=spans_.end()&&end->first<=in.last){in.first=(std::min)(in.first,end->first);in.last=(std::max)(in.last,end->last);++end;}
        if(i==end&&spans_.size()>=4096)return false;
        i=spans_.erase(i,end);spans_.insert(i,in);return true;
    }
    uint64_t size()const{uint64_t result=0;for(auto s:spans_)result+=s.last-s.first;return result;}
};
struct Parent{std::wstring path;uint64_t volume{},id{};friend bool operator<(Parent const&a,Parent const&b){return std::tie(a.volume,a.id,a.path)<std::tie(b.volume,b.id,b.path);}};
struct File{uint64_t id{},size{};std::vector<uint8_t> revision;friend bool operator<(File const&a,File const&b){return std::tie(a.id,a.size,a.revision)<std::tie(b.id,b.size,b.revision);}};
struct Update{Parent parent;uint64_t done{},total{};bool active{};};
class Meter{
    struct F{Ranges requested,accepted;};
    struct P{std::map<File,F> files;std::set<uint64_t> active;bool known=true;};
    struct R{File file;Span request;std::vector<Parent> parents;};
    std::map<Parent,P> parents_;std::map<uint64_t,R> requests_;
    static Update snapshot(Parent const& key,P const& p){
        Update u{key,0,0,!p.active.empty()&&p.known};
        if(!u.active)return u;
        for(auto const& [file_key,f]:p.files){(void)file_key;auto n=f.requested.size(),d=f.accepted.size();if(n>std::numeric_limits<uint64_t>::max()-u.total||d>n||d>std::numeric_limits<uint64_t>::max()-u.done)return {u.parent,0,0,false};u.total+=n;u.done+=d;}
        return u;
    }
public:
    std::vector<Update> begin(uint64_t request,File file,Span range,std::vector<Parent> ancestors){
        std::vector<Update> out;if(!request||range.first>=range.last||range.last>file.size||requests_.size()>=1024||requests_.contains(request))return out;
        // Install request ownership first, so an allocation failure cannot
        // strand a parent in an active epoch without a destructor cleanup.
        R record{file,range,{}};record.parents.reserve(ancestors.size());
        auto owner=requests_.emplace(request,std::move(record)).first;
        for(auto const& key:ancestors){if(!parents_.contains(key)&&parents_.size()>=4096)continue;owner->second.parents.push_back(key);auto& p=parents_[key];if(!p.files.contains(file)&&p.files.size()>=1024)p.known=false;else if(!p.files[file].requested.insert(range))p.known=false;p.active.insert(request);out.push_back(snapshot(key,p));}
        if(owner->second.parents.empty())requests_.erase(owner);return out;
    }
    std::vector<Update> accepted(uint64_t request,Span range){
        std::vector<Update> out;auto r=requests_.find(request);if(r==requests_.end())return out;
        range.first=(std::max)(range.first,r->second.request.first);range.last=(std::min)(range.last,r->second.request.last);if(range.first>=range.last)return out;
        for(auto const& key:r->second.parents){auto& p=parents_.at(key);if(p.known&&!p.files.at(r->second.file).accepted.insert(range))p.known=false;out.push_back(snapshot(key,p));}return out;
    }
    std::vector<Update> finish(uint64_t request){
        std::vector<Update> out;auto r=requests_.find(request);if(r==requests_.end())return out;
        for(auto const& key:r->second.parents){auto p=parents_.find(key);if(p==parents_.end())continue;p->second.active.erase(request);out.push_back(snapshot(key,p->second));if(p->second.active.empty())parents_.erase(p);}
        requests_.erase(r);return out;
    }
};
}
