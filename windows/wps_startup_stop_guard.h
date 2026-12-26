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
// Disconnect, Quit and an explicit reconnect all signal exactly the same
// existing child; the caller alone decides whether to start a new child
// after successful signalling and natural process exit. A mismatched private
// writer must never fall back to an unrelated pathname marker.
enum class SignalRoute { Pipe, LegacyMarker, Refuse };
constexpr SignalRoute signal_route(bool writerPresent,bool qualified) noexcept {
    return !writerPresent?SignalRoute::LegacyMarker:qualified?SignalRoute::Pipe:SignalRoute::Refuse;
}
static_assert(signal_route(true,matches(1,1,L"root",L"index",L"root",L"index",true,true))==SignalRoute::Pipe);
static_assert(signal_route(false,false)==SignalRoute::LegacyMarker);
static_assert(signal_route(true,matches(1,2,L"root",L"index",L"root",L"index",true,true))==SignalRoute::Refuse);
static_assert(signal_route(true,matches(1,1,L"root",L"index",L"root",L"newindex",true,true))==SignalRoute::Refuse);
static_assert(signal_route(true,matches(1,1,L"root",L"index",L"root",L"index",true,false))==SignalRoute::Refuse);
static_assert(matches(1,1,L"root",L"index",L"root",L"index",true,true));
static_assert(!matches(1,2,L"root",L"index",L"root",L"index",true,true));
static_assert(!matches(1,1,L"root",L"index",L"newroot",L"index",true,true));
static_assert(!matches(1,1,L"root",L"index",L"root",L"newindex",true,true));
static_assert(!matches(1,1,L"root",L"index",L"root",L"index",true,false));
static_assert(!matches(1,1,L"root",L"index",L"root",L"index",false,true));
}