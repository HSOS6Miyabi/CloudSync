#pragma once
#include <cstddef>
#include <string_view>

namespace wps_test_target {
// Pure UI-only admission: never turns a scope inferred from hidden or
// multiple selections into a write target. CLI/SDK contracts stay unchanged.
inline bool qualified(bool folders_scope,bool verified,bool truncated,std::size_t missing,
    std::size_t selected,std::size_t effective,bool exact_selection,bool ordinary_folder,
    long long group_id,long long file_id,std::wstring_view path) noexcept {
    if(!folders_scope||!verified||truncated||missing||selected!=1||effective!=1||
        !exact_selection||!ordinary_folder||group_id<=0||file_id<=0||path.empty())return false;
    // UI-only: reject control/formatting characters that can hide or reorder
    // the displayed target. Decode UTF-16 without denying valid non-BMP names.
    for(std::size_t i=0;i<path.size();++i){
        unsigned cp=static_cast<unsigned>(path[i]);
        if(cp>=0xd800&&cp<=0xdbff){
            if(++i>=path.size())return false;
            unsigned lo=static_cast<unsigned>(path[i]);
            if(lo<0xdc00||lo>0xdfff)return false;
            cp=0x10000+((cp-0xd800)<<10)+(lo-0xdc00);
        }else if(cp>=0xdc00&&cp<=0xdfff)return false;
        if(cp>0x10ffff||cp<0x20||(cp>=0x7f&&cp<=0x9f)||cp==0xad||
            (cp>=0x600&&cp<=0x605)||cp==0x61c||cp==0x6dd||cp==0x70f||
            (cp>=0x890&&cp<=0x891)||cp==0x8e2||cp==0x180e||
            (cp>=0x200b&&cp<=0x200f)||(cp>=0x2028&&cp<=0x202e)||
            (cp>=0x2060&&cp<=0x206f)||cp==0xfeff||(cp>=0xfff9&&cp<=0xfffb)||
            cp==0x110bd||cp==0x110cd||(cp>=0x13430&&cp<=0x1343f)||
            (cp>=0x1bca0&&cp<=0x1bca3)||(cp>=0x1d173&&cp<=0x1d17a)||
            cp==0xe0001||(cp>=0xe0020&&cp<=0xe007f))return false;
    }
    return true;
}
} // namespace wps_test_target
