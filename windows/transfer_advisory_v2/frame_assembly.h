#pragma once
// Pure input boundary, no pipe handles, OS calls or GUI. One fixed maximum
// frame buffer; caller bounds each read and retains only unconsumed input.
#include "wire_gate.h"
#include <cstring>
namespace transfer_advisory_v2_fixture {
constexpr std::size_t max_input=32768,max_frames_per_feed=64;
enum class FeedState { Consumed, BudgetReached, Closed };
struct FeedResult{std::size_t consumed,frames;FeedState state;};
class Assembly{
    std::array<char,max_frame> buffer_{};
    std::size_t used_=0,wanted_=head;
    bool closed_=false;
    void reset() noexcept{used_=0;wanted_=head;}
    void close() noexcept{reset();closed_=true;}
    bool qualify_header() noexcept{
        std::string_view b(buffer_.data(),head);
        if(b.substr(0,4)!="CSAP"||byte(b,4)!=2||byte(b,5)>4||byte(b,6)||byte(b,7))return false;
        auto len=little(b,8,4);
        if(len>max_frame-head)return false;
        wanted_=head+static_cast<std::size_t>(len);
        return true;
    }
public:
    bool closed()const noexcept{return closed_;}
    std::size_t buffered()const noexcept{return used_;}
    template<class Sink> FeedResult feed(std::string_view input,Sink&& sink){
        if(closed_)return {0,0,FeedState::Closed};
        if(input.size()>max_input){close();return {0,0,FeedState::Closed};}
        std::size_t consumed=0,frames=0;
        while(consumed<input.size()&&frames<max_frames_per_feed){
            auto n=std::min(wanted_-used_,input.size()-consumed);
            std::memcpy(buffer_.data()+used_,input.data()+consumed,n);
            used_+=n;consumed+=n;
            if(used_!=wanted_)continue;
            if(wanted_==head&&!qualify_header()){close();return {consumed,frames,FeedState::Closed};}
            if(used_!=wanted_)continue;
            auto complete=std::string_view(buffer_.data(),used_);
            if(!sink(complete)){close();return {consumed,frames,FeedState::Closed};}
            ++frames;reset();
        }
        return {consumed,frames,consumed==input.size()?FeedState::Consumed:FeedState::BudgetReached};
    }
    bool finish() noexcept{
        bool clean=!closed_&&used_==0;
        close();return clean;
    }
};
}
