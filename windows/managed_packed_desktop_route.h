#pragma once
// Narrow, read-only marker2 route discrimination. A registry marker is not
// an authenticated profile or credential grant; it can only prohibit V1
// fallback. No manager, writer, shell registration or secret reads here.
#include <string_view>
namespace managed_packed_desktop_route {
enum class RecordPresence { absent, present, uncertain };
enum class Route { ordinary, existing_managed_v1, marker2_requires_owner, incompatible };
constexpr Route classify(RecordPresence marker2,bool managed_v1) noexcept {
    if(marker2==RecordPresence::uncertain)return Route::incompatible;
    if(marker2==RecordPresence::present)return managed_v1?Route::incompatible:Route::marker2_requires_owner;
    return managed_v1?Route::existing_managed_v1:Route::ordinary;
}
constexpr bool ordinary_permitted(RecordPresence marker2,bool managed_v1) noexcept{return classify(marker2,managed_v1)==Route::ordinary;}
enum class Status { unavailable,no_wake,queued,paused,stopped,retained,terminal_review };
struct VerifiedStatusFacts {
    bool exactInstalledPair{},exactExplicitProfile{},authenticatedNaturalChild{},sameCurrentBinding{};
    bool noBackground{},noV1{},noActivePassControl{};
};
constexpr Status status(VerifiedStatusFacts const& f,std::wstring_view raw) noexcept{
    if(!(f.exactInstalledPair&&f.exactExplicitProfile&&f.authenticatedNaturalChild&&f.sameCurrentBinding&&f.noBackground&&f.noV1&&f.noActivePassControl))return Status::unavailable;
    if(raw==L"no_wake")return Status::no_wake;
    if(raw==L"wake_queued")return Status::queued;
    if(raw==L"paused")return Status::paused;
    if(raw==L"stopped")return Status::stopped;
    if(raw==L"held_retained_attempt"||raw==L"held_unqualified_control")return Status::retained;
    if(raw==L"terminal_receipt_requires_current_readback")return Status::terminal_review;
    return Status::unavailable;
}
constexpr bool may_claim_synchronized(Status) noexcept{return false;}
constexpr bool production_control_grant(Status) noexcept{return false;}

enum class DesktopPhase { unavailable, ready, running, pause_requested, paused, stop_requested, stopped, hold };
struct VerifiedDesktopOwnerFacts {
    bool exactCompanionPair{}, explicitMarker2Profile{}, verifiedDpapiGrant{}, separateControlBoundary{}, noV1{};
};
constexpr DesktopPhase classify_desktop_phase(VerifiedDesktopOwnerFacts const& f, std::wstring_view raw) noexcept {
    if(!(f.exactCompanionPair&&f.explicitMarker2Profile&&f.verifiedDpapiGrant&&f.separateControlBoundary&&f.noV1))return DesktopPhase::unavailable;
    if(raw==L"ready")return DesktopPhase::ready;
    if(raw==L"running")return DesktopPhase::running;
    if(raw==L"pause_requested")return DesktopPhase::pause_requested;
    if(raw==L"paused")return DesktopPhase::paused;
    if(raw==L"stop_requested")return DesktopPhase::stop_requested;
    if(raw==L"stopped")return DesktopPhase::stopped;
    if(raw==L"hold")return DesktopPhase::hold;
    return DesktopPhase::unavailable;
}
constexpr bool implicit_restart_permitted(DesktopPhase) noexcept { return false; }
}
