#pragma once
// Shared read-only browse request envelope. A generation must come from a
// positively qualified live owner observation; UI counters are never owner
// authority. Epochs fence overlapping views on this machine.
#include "reference_page_ui.h"
#include <atomic>
#include <optional>
#include <stdexcept>
#include <algorithm>

namespace browse_observe_ui {
using J=winrt::Windows::Data::Json::JsonObject;
using V=winrt::Windows::Data::Json::JsonValue;
constexpr uint64_t maxExact=9007199254740991ULL;
inline std::optional<uint64_t> owner_generation(J const& observed){
    if(!observed.HasKey(L"browse_workspace_generation"))return {};
    auto value=reference_inventory_ui::integer(observed,L"browse_workspace_generation",maxExact);
    if(!value||!*value)throw std::runtime_error("invalid owner browse workspace generation");
    return *value;
}
struct RecycleIdentity{
    std::wstring binding,origin;
    bool operator==(RecycleIdentity const&) const=default;
};
inline bool valid_recycle_identity(RecycleIdentity const& identity){
    return reference_inventory_ui::exact_digest(identity.binding)&&
        (identity.origin==L"managed"||identity.origin==L"native"||identity.origin==L"unselected");
}
inline std::optional<RecycleIdentity> recycle_identity(J const& observed){
    if(!owner_generation(observed))return {};
    if(!observed.GetNamedBoolean(L"recycle_browse_readonly"))
        throw std::runtime_error("recycle browse observation is not read-only");
    RecycleIdentity identity{std::wstring(observed.GetNamedString(L"recycle_browse_binding")),
        std::wstring(observed.GetNamedString(L"recycle_browse_origin"))};
    if(!valid_recycle_identity(identity))throw std::runtime_error("invalid recycle browse owner scope or origin");
    return identity;
}
inline uint64_t next_epoch(uint64_t floor=0){
    static std::atomic<uint64_t> last{0};
    auto previous=last.load(std::memory_order_relaxed);
    for(;;){
        // System uptime is monotonic across desktop processes in this boot.
        // The atomic counter handles multiple views issuing in the same ms.
        auto base=std::max(std::max(previous,floor),uint64_t(GetTickCount64()));
        if(base>=maxExact)throw std::runtime_error("browse snapshot epoch exhausted");
        auto next=base+1;
        if(last.compare_exchange_weak(previous,next,std::memory_order_relaxed))return next;
    }
}
inline void attach(J const& request,uint64_t generation,uint64_t epoch,bool refresh,
                   std::wstring const& historySubject={},std::optional<RecycleIdentity> const& recycle={}){
    if(!generation||generation>maxExact||!epoch||epoch>maxExact)
        throw std::runtime_error("missing qualified browse envelope");
    if((!historySubject.empty())==bool(recycle)|| (recycle&&!valid_recycle_identity(*recycle)))
        throw std::runtime_error("exact history or recycle browse metadata binding required");
    if(!historySubject.empty()&&!reference_inventory_ui::exact_digest(historySubject))
        throw std::runtime_error("invalid ordinary archive metadata binding");
    J browse;
    browse.Insert(L"workspace_generation",V::CreateNumberValue(static_cast<double>(generation)));
    browse.Insert(L"snapshot_epoch",V::CreateNumberValue(static_cast<double>(epoch)));
    browse.Insert(L"refresh",V::CreateBooleanValue(refresh));
    if(!historySubject.empty())browse.Insert(L"history_metadata_binding",V::CreateStringValue(winrt::hstring(historySubject)));
    if(recycle){
        browse.Insert(L"recycle_metadata_binding",V::CreateStringValue(winrt::hstring(recycle->binding)));
        browse.Insert(L"recycle_origin_label",V::CreateStringValue(winrt::hstring(recycle->origin)));
    }
    request.Insert(L"browse_observe",browse);
}
inline bool matches(J const& reply,uint64_t generation,uint64_t epoch){
    auto actual=owner_generation(reply);
    auto snapshot=reference_inventory_ui::integer(reply,L"snapshot_epoch",maxExact);
    return actual==generation&&snapshot==epoch;
}
} // namespace browse_observe_ui
