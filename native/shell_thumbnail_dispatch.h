#pragma once
#include <optional>
#include <cstdint>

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
// Metadata from the same no-data-access handle that established residency.
// This sampled identity/version check is not a content hash.
struct ResidentWitness {
    std::uint64_t volume,file_index,extent,last_write;
    bool operator==(const ResidentWitness& b) const {
        return volume==b.volume&&file_index==b.file_index&&extent==b.extent&&last_write==b.last_write;
    }
};
// A decoder may complete after its verified local item became unavailable.
template<class Bitmap,class Observe,class Dispose>
bool accept_local_bitmap(bool strict,Bitmap& bitmap,Observe observe,Dispose dispose){
    if(!bitmap)return false;
    if(!strict||observe())return true;
    dispose(bitmap);bitmap={};return false;
}
// A local-first attempt is allowed only while fresh metadata continues to
// describe a resident item. Once that observation is lost, do not resume the
// same local chain. Old delegation for other providers is unchanged.
class LocalAttemptFence {
    bool initially_resident_,blocked_=false;
public:
    explicit LocalAttemptFence(bool initially_resident):initially_resident_(initially_resident){}
    bool blocked() const {return blocked_;}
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
