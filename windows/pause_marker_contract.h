#pragma once
#include <cstdint>
#include <limits>
#include <string_view>

namespace pause_marker {
// Indeterminate observations are treated as active by the desktop. A stale
// transition can only be cleared by confirmed absence or a valid expiry.
constexpr bool content_active(std::string_view value,std::uint64_t now) noexcept {
    constexpr std::string_view whitespace=" \r\n\t\v\f";
    auto first=value.find_first_not_of(whitespace);
    if(first==std::string_view::npos)return true;
    value=value.substr(first,value.find_last_not_of(whitespace)-first+1);
    if(value.front()=='+')value.remove_prefix(1);
    if(value.empty())return true;
    std::uint64_t until=0;
    for(char c:value){
        if(c<'0'||c>'9')return true;
        auto digit=static_cast<std::uint64_t>(c-'0');
        if(until>((std::numeric_limits<std::uint64_t>::max)()-digit)/10)return true;
        until=until*10+digit;
    }
    return until==0||until>now;
}
constexpr bool clear_unacknowledged_on_error(bool stable_child,bool pausing,bool paused,bool marker_active_or_unknown) noexcept {
    return stable_child&&pausing&&!paused&&!marker_active_or_unknown;
}
}
