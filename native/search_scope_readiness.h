#pragma once
#include <cstdint>
#include <string>
#include <vector>
// Internal C++ contract only. No ABI change to existing provider calls.
enum class SearchReadiness : int32_t {
    scope_included=0, deferred_service=1, service_disabled=2, service_missing=3,
    service_unavailable=4, not_content_indexed=5, scope_excluded=6,
    receipt_ambiguous=7, root_unqualified=8, query_unavailable=9, scope_missing_manual=10
};
// Connection-scoped policy shared with tests; no Windows or registry calls.
// Readiness is advisory: even a successful scope query establishes neither
// file-sync success nor rendered Explorer progress. Keep OS observations
// distinct from permission to mutate a single, currently owned scope.
constexpr bool search_scope_allows_enrollment(bool included,bool exact_rule,bool conflict,bool permitted_reason) noexcept {
    return !included&&!exact_rule&&!conflict&&permitted_reason;
}
// Once a deliberate boundary or inclusion is observed, this connection
// cannot recreate a subsequently missing rule. Only a fresh connection
// can obtain a new ticket; an existing receipt still forbids replay.
constexpr bool search_readiness_blocks_repair(SearchReadiness state) noexcept {
    return state==SearchReadiness::scope_included||state==SearchReadiness::scope_excluded||
           state==SearchReadiness::not_content_indexed||state==SearchReadiness::receipt_ambiguous||
           state==SearchReadiness::scope_missing_manual||state==SearchReadiness::root_unqualified;
}
// Transient/unknown observations get a short retry. Other outcomes are
// rechecked at the normal maintenance interval, not in a CF callback.
constexpr uint64_t search_readiness_retry_ms(SearchReadiness state) noexcept {
    const bool deferred=state==SearchReadiness::deferred_service||state==SearchReadiness::service_unavailable||
                        state==SearchReadiness::query_unavailable;
    return deferred?30'000:300'000;
}
enum class SearchServiceState { running, deferred, disabled, missing, unavailable };
struct SearchReadinessEvidence {
    bool exact_root=false, no_content_index=false;
    SearchServiceState service=SearchServiceState::unavailable;
    bool scope_query_ok=false, included=false, marker_absent=false;
    bool exact_rule=false, conflict=false, permitted_reason=false, permit_repair=false;
};
struct SearchReadinessDecision {SearchReadiness state;bool enroll;};
constexpr SearchReadinessDecision classify_search_readiness(SearchReadinessEvidence e) noexcept {
    if(!e.exact_root)return {SearchReadiness::root_unqualified,false};
    if(e.no_content_index)return {SearchReadiness::not_content_indexed,false};
    switch(e.service){
        case SearchServiceState::disabled:return {SearchReadiness::service_disabled,false};
        case SearchServiceState::missing:return {SearchReadiness::service_missing,false};
        case SearchServiceState::deferred:return {SearchReadiness::deferred_service,false};
        case SearchServiceState::unavailable:return {SearchReadiness::service_unavailable,false};
        case SearchServiceState::running:break;
    }
    if(!e.scope_query_ok)return {SearchReadiness::query_unavailable,false};
    if(e.included)return {SearchReadiness::scope_included,false};
    if(!e.marker_absent)return {SearchReadiness::receipt_ambiguous,false};
    if(!search_scope_allows_enrollment(e.included,e.exact_rule,e.conflict,e.permitted_reason))
        return {SearchReadiness::scope_excluded,false};
    if(!e.permit_repair)return {SearchReadiness::scope_missing_manual,false};
    return {SearchReadiness::query_unavailable,true};
}
struct SearchScopeTicket {
    std::wstring root, id;
    std::vector<uint8_t> context;
};
extern "C" int32_t cs_shell_search_scope_capture(const wchar_t*,SearchScopeTicket*) noexcept;
extern "C" SearchReadiness cs_shell_search_scope_maintain(const SearchScopeTicket*,bool) noexcept;
