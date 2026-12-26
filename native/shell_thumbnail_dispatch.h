#pragma once
#include <optional>

namespace cloudsync::shell_thumbnail_dispatch {
// Only a successful non-pending extraction transfers ownership to its caller.
// A partial bitmap returned on a retry/failure remains ours to dispose.
enum class ExtractAttempt { accepted,retry,failed };
template<class Bitmap,class Dispose>
ExtractAttempt extract_attempt(bool pending,bool succeeded,Bitmap bitmap,Dispose dispose){
    if(!pending&&succeeded&&bitmap)return ExtractAttempt::accepted;
    if(bitmap)dispose(bitmap);
    return pending?ExtractAttempt::retry:ExtractAttempt::failed;
}
// A local-first attempt is allowed only while fresh metadata continues to
// describe a resident item. Once that observation is lost, do not resume the
// same local chain. Old delegation for other providers is unchanged.
class LocalAttemptFence {
    bool initially_resident_,blocked_=false;
public:
    explicit LocalAttemptFence(bool initially_resident):initially_resident_(initially_resident){}
    template<class Observe> bool still_resident(Observe observe){
        if(!initially_resident_||blocked_)return false;
        if(!observe())blocked_=true;
        return !blocked_;
    }
    template<class Observe> bool allow(Observe observe){
        return !initially_resident_||still_resident(observe);
    }
    template<class Observe,class Attempt> bool attempt(Observe observe,Attempt perform){
        return allow(observe)&&perform();
    }
};
// Preserve the existing fallback when no saved original is usable. The new
// second attempt after a valid original fails requires a distinct saved
// fallback and a fresh local-residency observation. No handler discovery here.
template<class Handler,class Attempt,class Same,class Resident>
bool try_saved_handlers(const std::optional<Handler>& original,const std::optional<Handler>& fallback,
                        Attempt attempt,Same same,Resident resident){
    if(original&&attempt(*original))return true;
    if(!fallback)return false;
    if(original&&(same(*original,*fallback)||!resident()))return false;
    return attempt(*fallback);
}
}
