#pragma once
#include <cstdint>
#include <optional>
#include <string_view>
namespace recycle_settings_ui {
// These are exact scoped common backend observations, never provider names.
enum class Evidence{Qualified,Advertised,Unsupported,Unknown};
enum class Presence{Present,Absent,Unknown};
enum class View{Unavailable,NativeScopedInventory,OwnedNativeReceiptIndex,ManagedScopedInventory};
enum class RecentReactivation{Active,NotApplicableNative,NotApplicableDisabled,Unqualified};
inline RecentReactivation parse_recent_status(std::wstring_view value){
    if(value==L"active")return RecentReactivation::Active;
    if(value==L"not_applicable_native")return RecentReactivation::NotApplicableNative;
    if(value==L"not_applicable_disabled")return RecentReactivation::NotApplicableDisabled;
    return RecentReactivation::Unqualified;
}
enum class Route{NativeRequired,NativeDisabled,ManagedOff,ManagedQualificationHold,ManagedEnabled,PresenceUnknownHold,ResticQualificationHold,ScopeUnknownHold};
enum class Origin{Native,Managed};
inline constexpr std::wstring_view origin_wire(Origin value){return value==Origin::Native?L"native":L"managed";}
enum class Strategy{ProviderDefault,NativeProvider,MoveToOwnedTrash};
inline std::optional<Strategy> parse_strategy(std::wstring_view value){
    if(value==L"provider_default")return Strategy::ProviderDefault;
    if(value==L"native_provider")return Strategy::NativeProvider;
    if(value==L"move_to_owned_trash")return Strategy::MoveToOwnedTrash;
    return {};
}
inline constexpr std::wstring_view strategy_wire(Strategy value){
    switch(value){case Strategy::ProviderDefault:return L"provider_default";case Strategy::NativeProvider:return L"native_provider";default:return L"move_to_owned_trash";}
}
inline constexpr std::wstring_view managed_strategy=L"move_to_owned_trash";
struct Policy {
    std::optional<bool> requested;
    std::optional<uint32_t> retentionDays;
    std::optional<uint64_t> retentionMaxBytes;
    uint32_t deleteDelaySeconds=4;
    uint32_t historyRecentSeconds=3600;
    bool strategyKnown=true;
    Strategy strategy=Strategy::ProviderDefault;
    bool operator==(Policy const&) const = default;
};
struct Operations{
    Evidence send=Evidence::Unknown,list=Evidence::Unknown,preview=Evidence::Unknown,restore=Evidence::Unknown,permanentDelete=Evidence::Unknown,purge=Evidence::Unknown;
};
struct Snapshot{
    Presence native=Presence::Unknown;View view=View::Unavailable;Route route=Route::PresenceUnknownHold;
    std::optional<bool> effectiveEnabled;
    RecentReactivation recentReactivation=RecentReactivation::Unqualified;
    Operations operations,nativeOperations,managedOperations;
    std::optional<Strategy> selectedStrategy;
    bool observed=false,ownerQualified=false,completeInventory=false,strategyLockedNative=false,canToggleOff=false;
    // Must come from *prospective* owner qualification, not effective send
    // (managed_off deliberately masks send as Unsupported).
    bool canToggleOn=false,policyEditable=false;
    // Explicit prospective route switch proof, not native presence. Until
    // common owner supplies the new strategy wire, both remain false.
    bool canSelectNative=false,canSelectManaged=false;
    Policy policy;
};
struct Access {bool toggleOn=false,toggleOff=false,policy=false,historyWindow=false,browse=false,preview=false,restore=false,permanentDelete=false,purge=false;};
inline Access access(Snapshot const& s,bool selected){
    Access a;if(!s.observed||!s.ownerQualified||!s.policy.strategyKnown||s.route==Route::ResticQualificationHold)return a;
    auto q=[](Evidence e){return e==Evidence::Qualified;};
    a.toggleOn=s.effectiveEnabled==std::optional<bool>{false}&&s.canToggleOn;
    a.toggleOff=s.effectiveEnabled==std::optional<bool>{true}&&s.canToggleOff;
    a.policy=s.policyEditable;
    // Native *route* never participates in a second CS history layer.
    // A provider which offers native recycle may explicitly use a qualified
    // CS-owned route instead. Presence alone does not decide current route.
    a.historyWindow=a.policy&&s.route==Route::ManagedEnabled&&s.selectedStrategy==Strategy::MoveToOwnedTrash&&
        q(s.operations.send)&&q(s.operations.restore)&&s.effectiveEnabled==std::optional<bool>{true}&&s.recentReactivation==RecentReactivation::Active;
    const bool ownedIndex=s.view==View::OwnedNativeReceiptIndex;
    a.browse=ownedIndex||((s.view==View::NativeScopedInventory||s.view==View::ManagedScopedInventory)&&q(s.operations.list));
    a.preview=a.browse&&selected&&q(s.operations.preview);
    a.restore=a.browse&&selected&&q(s.operations.restore);
    a.permanentDelete=a.browse&&selected&&q(s.operations.permanentDelete);
    a.purge=a.browse&&s.completeInventory&&q(s.operations.permanentDelete)&&q(s.operations.purge);
    return a;
}
inline std::optional<uint64_t> positive_decimal(std::wstring_view text,uint64_t max){
    if(text.empty())return {};
    uint64_t n=0;for(auto ch:text){
        if(ch<L'0'||ch>L'9')return {};
        auto digit=static_cast<uint64_t>(ch-L'0');
        if(digit>max||n>(max-digit)/10)return {};
        n=n*10+digit;
    }
    return n?std::optional<uint64_t>{n}:std::nullopt;
}
inline bool strategy_selectable(Snapshot const& s,Strategy proposed){
    if(!s.observed||!s.ownerQualified||!s.policyEditable||!s.policy.strategyKnown)return false;
    if(proposed==s.policy.strategy)return true;
    if(proposed==Strategy::NativeProvider)return s.canSelectNative;
    if(proposed==Strategy::MoveToOwnedTrash)return s.canSelectManaged;
    return s.native==Presence::Present?s.canSelectNative:s.native==Presence::Absent?s.canSelectManaged:false;
}
inline bool valid_policy(Policy const& p){
    return p.strategyKnown&&(!p.retentionDays||*p.retentionDays>0)&&(!p.retentionMaxBytes||*p.retentionMaxBytes>0)&&
        p.deleteDelaySeconds>=1&&p.deleteDelaySeconds<=300&&p.historyRecentSeconds>=1&&p.historyRecentSeconds<=604800;
}
struct DestructivePreview{bool qualified=false;uint64_t count=0;std::optional<uint64_t> bytes;std::wstring_view token;};
inline bool confirmed_preview(DestructivePreview const& p,bool irreversible){
    if(!irreversible||!p.qualified||!p.count||p.token.size()!=64)return false;
    bool nonzero=false;for(auto c:p.token){if(!((c>=L'0'&&c<=L'9')||(c>=L'a'&&c<=L'f')))return false;nonzero|=c!=L'0';}
    return nonzero;
}
// UI accepts only explicit alternate leaf. The owner still validates actual
// target name/scope, collision+logical-ID continuity before any restoration.
inline bool alternate_leaf(std::wstring_view s){
    if(s.empty()||s==L"."||s==L".."||s.size()>255||s.back()==L'.'||s.back()==L' ')return false;
    for(auto c:s)if(c<32||std::wstring_view(L"\\/:*?\"<>|").find(c)!=std::wstring_view::npos)return false;
    return true;
}
}
