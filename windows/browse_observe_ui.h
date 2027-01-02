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
                   std::wstring const& historySubject={}){
    if(!generation||generation>maxExact||!epoch||epoch>maxExact)
        throw std::runtime_error("missing qualified browse envelope");
    if(!historySubject.empty()&&!reference_inventory_ui::exact_digest(historySubject))
        throw std::runtime_error("invalid ordinary archive metadata binding");
    J browse;
    browse.Insert(L"workspace_generation",V::CreateNumberValue(static_cast<double>(generation)));
    browse.Insert(L"snapshot_epoch",V::CreateNumberValue(static_cast<double>(epoch)));
    browse.Insert(L"refresh",V::CreateBooleanValue(refresh));
    if(!historySubject.empty())browse.Insert(L"history_metadata_binding",V::CreateStringValue(winrt::hstring(historySubject)));
    request.Insert(L"browse_observe",browse);
}
inline bool matches(J const& reply,uint64_t generation,uint64_t epoch){
    auto actual=owner_generation(reply);
    auto snapshot=reference_inventory_ui::integer(reply,L"snapshot_epoch",maxExact);
    return actual==generation&&snapshot==epoch;
}
} // namespace browse_observe_ui
