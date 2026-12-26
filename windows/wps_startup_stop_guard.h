#pragma once
#include <cstdint>
#include <string_view>
// Only the private stop channel created for the current child and its launch locations can
// be signalled. Cancellation never writes a path or selects another process.
namespace wps_startup_stop_guard {
constexpr bool matches(std::uintptr_t pipeChild,std::uintptr_t child,
    std::wstring_view launchRoot,std::wstring_view launchState,
    std::wstring_view activeRoot,std::wstring_view activeState,bool wps,bool childLive) noexcept {
    return pipeChild!=0&&pipeChild==child&&wps&&childLive&&!launchRoot.empty()&&!launchState.empty()
        &&launchRoot==activeRoot&&launchState==activeState;
}
static_assert(matches(1,1,L"root",L"index",L"root",L"index",true,true));
static_assert(!matches(1,2,L"root",L"index",L"root",L"index",true,true));
static_assert(!matches(1,1,L"root",L"index",L"newroot",L"index",true,true));
static_assert(!matches(1,1,L"root",L"index",L"root",L"newindex",true,true));
static_assert(!matches(1,1,L"root",L"index",L"root",L"index",true,false));
static_assert(!matches(1,1,L"root",L"index",L"root",L"index",false,true));
}