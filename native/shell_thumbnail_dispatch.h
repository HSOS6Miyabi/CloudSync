#pragma once
#include <optional>

namespace cloudsync::shell_thumbnail_dispatch {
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
