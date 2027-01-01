#pragma once
#include <cstdint>
#include <optional>
#include <string_view>
// The common capability observer supplies these facts; never infer them
// from driver names. UI authorization remains advisory; owner revalidates.
namespace processor_history_ui {
enum class Strategy { MoveAndArchive };
inline constexpr std::wstring_view strategy_wire=L"move_and_archive";
inline std::optional<Strategy> parse_strategy(std::wstring_view wire){
    if(wire==strategy_wire)return Strategy::MoveAndArchive;
    return {}; // Unknown is never silently coerced.
}
enum class NativeHistory { Unknown, Unsupported, Native };
struct State {
    bool enabled=false;
    std::optional<uint32_t> maxVersions;
    std::optional<Strategy> strategy=Strategy::MoveAndArchive;
};
struct Capability {
    bool observed=false,restic=false,ownedScope=false,reliableMove=false,permanentDelete=false;
    NativeHistory native=NativeHistory::Unknown;
};
struct Access {
    bool enable=false,disable=false,retention=false,purge=false,nativeWarning=false;
};
inline Access access(Capability const& c,State const& current,bool ownerQualified){
    Access a;
    if(!ownerQualified||!c.observed||c.restic||!c.ownedScope||!current.strategy)return a;
    a.nativeWarning=c.native==NativeHistory::Native;
    a.disable=current.enabled; // stop new history; never purge
    a.retention=c.permanentDelete;
    a.purge=c.permanentDelete; // independent of enabled and move capability
    a.enable=c.reliableMove&&c.permanentDelete&&c.native!=NativeHistory::Unknown;
    return a;
}
enum class Decision { NoChange, Hold, NeedNativeConfirmation, NeedRetentionPreview, Ready };
inline Decision decide(State const& prior,State const& draft,Capability const& c,bool ownerQualified,bool confirmedNative,bool confirmedRetentionPreview){
    if(!prior.strategy||!draft.strategy||prior.strategy!=draft.strategy)return Decision::Hold;
    const bool toggle=prior.enabled!=draft.enabled,limit=prior.maxVersions!=draft.maxVersions;
    if(!toggle&&!limit)return Decision::NoChange;
    if(draft.maxVersions&&!*draft.maxVersions)return Decision::Hold;
    if(draft.enabled&&!draft.maxVersions)return Decision::Hold;
    auto a=access(c,prior,ownerQualified);
    if(toggle&&(draft.enabled?!a.enable:!a.disable))return Decision::Hold;
    if(limit&&!a.retention)return Decision::Hold;
    if(toggle&&draft.enabled&&a.nativeWarning&&!confirmedNative)return Decision::NeedNativeConfirmation;
    // Unbounded→bounded may remove old archives, too. Confirmation is bound
    // to actual owner preview, not an editable count or a UI checkbox.
    const bool lower=limit&&draft.maxVersions&&(!prior.maxVersions||*draft.maxVersions<*prior.maxVersions);
    if(lower&&!confirmedRetentionPreview)return Decision::NeedRetentionPreview;
    return Decision::Ready;
}
struct PurgePreview{
    bool observed=false;
    uint64_t count=0;
    std::optional<uint64_t> storedBytes;
    std::wstring_view digest;
};
inline bool purge_confirmable(Capability const& c,State const& prior,bool ownerQualified,PurgePreview const& p){
    if(!access(c,prior,ownerQualified).purge||!p.observed||!p.count||p.digest.size()!=64)return false;
    bool nonzero=false;
    for(auto ch:p.digest){if(!((ch>=L'0'&&ch<=L'9')||(ch>=L'a'&&ch<=L'f')))return false;nonzero|=ch!=L'0';}
    return nonzero;
}
} // namespace processor_history_ui
