#pragma once
#include <array>
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <string_view>
// Notification state is not a property store or a transfer authority. Windows
// may expose derived flags even after a successful volatile Commit. Remember
// only enough of the last *successful* provider sample to avoid sending a
// parent-directory refresh for every byte. Never use this cache to write flags.
namespace cs_shell_progress_notify {
struct Identity {uint64_t volume{};std::array<uint8_t,16> id{};friend bool operator==(Identity const&,Identity const&)=default;};
struct Sample {std::optional<Identity> identity;bool active{};uint64_t completed{},total{};uint32_t before{},after{};};
class Tracker {
    struct Record {Sample value;uint64_t sequence;};
    std::map<std::wstring,Record,std::less<>> records_;
    uint64_t sequence_=0;
    const size_t capacity_;
public:
    explicit Tracker(size_t capacity=4096):capacity_(capacity){}
    bool committed(std::wstring const& path,Sample current,uint32_t transfer_bit){
        auto found=records_.find(path);
        const bool prior=found!=records_.end()&&found->second.value.identity==current.identity;
        bool refresh=current.active||current.before!=current.after;
        if(prior){auto const& old=found->second.value;
            const auto nontransfer=~transfer_bit;
            refresh=old.active!=current.active||
                (current.active&&old.active&&current.completed==0&&old.completed!=0)||
                (old.before&nontransfer)!=(current.before&nontransfer)||
                (old.after&nontransfer)!=(current.after&nontransfer);
        }
        if(found==records_.end()){
            if(!capacity_)return refresh;
            if(records_.size()>=capacity_){
                // Prefer eviction of a finished phase; never reset the entire
                // map on a single busy workspace or grow with path count.
                auto victim=records_.begin();for(auto i=records_.begin();i!=records_.end();++i){
                    if((victim->second.value.active&&!i->second.value.active)||
                       (victim->second.value.active==i->second.value.active&&victim->second.sequence>i->second.sequence))victim=i;
                }
                records_.erase(victim);
            }
            records_.emplace(path,Record{current,++sequence_});
        }else found->second=Record{current,++sequence_};
        return refresh;
    }
    void clear_path(std::wstring const& path){records_.erase(path);}
    void clear_root(std::wstring root){
        if(root.empty())return;
        while(root.size()>3&&root.back()==L'\\')root.pop_back();
        for(auto i=records_.begin();i!=records_.end();){auto const& path=i->first;
            const bool related=path==root||(path.size()>root.size()&&path.compare(0,root.size(),root)==0&&(root.back()==L'\\'||path[root.size()]==L'\\'));
            if(related)i=records_.erase(i);else ++i;
        }
    }
    size_t size()const noexcept{return records_.size();}
};
}
