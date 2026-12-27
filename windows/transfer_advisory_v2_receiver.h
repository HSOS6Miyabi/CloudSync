#pragma once
#include "transfer_advisory_v2/frame_assembly.h"

namespace transfer_advisory_v2_receiver {
namespace wire=transfer_advisory_v2_fixture;
using Child=std::uintptr_t;
using Generation=wire::Generation;
struct SourceStamp { Child child; Generation generation; };
struct AuthorityStamp { SourceStamp source; std::uint64_t epoch,pass; };
struct Identity { std::string path; wire::Direction direction; };
struct Snapshot { Identity identity; wire::Counts counts; };

// UI-thread-only receiver authenticated by exact child + generation + pass.
class Receiver {
    Child child_=0;
    Generation generation_{};
    std::optional<wire::Gate> gate_;
    wire::Assembly assembly_;
    std::map<std::uint64_t,Identity> identities_;
    bool in_pass_=false,hello_=false;
    std::uint64_t announced_=0,high_pass_=0,epoch_=0;
    bool matches(Child child,Generation const& generation)const noexcept{
        return gate_&&child&&child_==child&&generation_==generation;
    }
    bool matches_authority(AuthorityStamp const& stamp)const noexcept{
        return matches(stamp.source.child,stamp.source.generation)&&stamp.epoch==epoch_&&stamp.pass==announced_;
    }
    bool advance_epoch()noexcept{
        if(epoch_==UINT64_MAX){retire();return false;}
        ++epoch_;return true;
    }
    void reset_pass()noexcept{
        in_pass_=false;announced_=0;identities_.clear();if(gate_)gate_->close_pass();
    }
public:
    bool armed()const noexcept{return gate_.has_value();}
    void retire()noexcept{
        reset_pass();gate_.reset();child_=0;generation_={};hello_=false;high_pass_=0;epoch_=0;assembly_=wire::Assembly{};
    }
    bool arm(Child child,Generation const& generation)noexcept{
        if(armed()||!child||!wire::nonzero(generation))return false;
        child_=child;generation_=generation;gate_.emplace(generation);epoch_=1;return true;
    }
    std::optional<SourceStamp> capture_source(Child child)const noexcept{
        if(!gate_||!child||child_!=child)return {};
        return SourceStamp{child,generation_};
    }
    std::optional<AuthorityStamp> stamp_line(SourceStamp const& source)const noexcept{
        if(!matches(source.child,source.generation))return {};
        return AuthorityStamp{source,epoch_,announced_};
    }
    void authoritative_start(AuthorityStamp const& stamp,bool eligible)noexcept{
        if(!matches_authority(stamp)||!advance_epoch())return;
        reset_pass();in_pass_=eligible;
    }
    void authoritative_end(AuthorityStamp const& stamp)noexcept{
        if(matches_authority(stamp)&&advance_epoch())reset_pass();
    }
    bool announce(Child child,Generation const& generation,std::uint64_t pass)noexcept{
        if(!matches(child,generation)||!in_pass_||announced_||!pass||pass<=high_pass_)return false;
        if(hello_&&!gate_->open_pass(pass))return false;
        announced_=pass;high_pass_=pass;return true;
    }
    std::size_t active_count()const noexcept{return gate_?gate_->active_count():0;}
    std::optional<wire::Counts> observed(std::uint64_t attempt)const{
        return gate_?gate_->observed(attempt):std::optional<wire::Counts>{};
    }
    std::optional<Snapshot> snapshot(Child child,Generation const& generation,std::uint64_t pass,std::uint64_t attempt)const{
        if(!matches(child,generation)||!in_pass_||announced_!=pass||!pass)return {};
        auto it=identities_.find(attempt);auto counts=gate_->observed(attempt);
        if(it==identities_.end()||!counts)return {};
        return Snapshot{it->second,*counts};
    }
    template<class Visit>
    void for_each_active(Child child,Generation const& generation,Visit&& visit)const{
        if(!matches(child,generation)||!in_pass_||!announced_)return;
        for(auto const& [attempt,id]:identities_){
            if(auto counts=gate_->observed(attempt))visit(Snapshot{id,*counts});
        }
    }
    wire::FeedResult feed(Child child,Generation const& generation,std::string_view input)noexcept{
        if(!matches(child,generation))return {0,0,wire::FeedState::Closed};
        try{
            auto result=assembly_.feed(input,[this](std::string_view raw){
                auto admission=gate_->feed(raw);
                if(admission==wire::Admission::Closed)return false;
                if(admission!=wire::Admission::Accepted)return true;
                auto kind=static_cast<wire::Kind>(wire::byte(raw,5));
                if(kind==wire::Kind::Hello){
                    hello_=true;
                    if(in_pass_&&announced_&&!gate_->open_pass(announced_))return false;
                }else if(kind==wire::Kind::Start){
                    auto f=wire::parse(raw);
                    if(!f||identities_.size()>=wire::max_active||
                       !identities_.emplace(f->attempt,Identity{std::string(f->path),f->direction}).second)return false;
                }else if(kind==wire::Kind::Complete||kind==wire::Kind::Error){
                    if(identities_.erase(wire::little(raw,36,8))!=1)return false;
                }
                return true;
            });
            if(result.state==wire::FeedState::Closed)retire();
            return result;
        }catch(...){retire();return {0,0,wire::FeedState::Closed};}
    }
    bool eof(Child child,Generation const& generation)noexcept{
        if(!matches(child,generation))return false;
        bool clean=assembly_.finish();retire();return clean;
    }
};
}
