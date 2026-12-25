#pragma once
#include <cstdint>
// Pure bounded observation of the SAME retained Job. No effect or new authority.
namespace cloudsync_job_fence {
struct Observation { bool known; std::uint32_t active; std::uint32_t api_error; };
enum class Outcome { Empty, ApiError, Deadline };
struct Result { Outcome outcome; Observation last; };
template<class Now,class Query,class Wait>
Result wait_zero(std::uint64_t deadline,Now now,Query query,Wait wait){
    Observation last{false,0,0};
    for(;;){
        if(now()>=deadline)return {Outcome::Deadline,last};
        last=query();
        if(!last.known)return {Outcome::ApiError,last};
        if(now()>=deadline)return {Outcome::Deadline,last};
        if(last.active==0)return {Outcome::Empty,last};
        const auto t=now();
        if(t>=deadline)return {Outcome::Deadline,last};
        const auto remaining=deadline-t;
        wait(remaining<10?remaining:10);
    }
}
}
