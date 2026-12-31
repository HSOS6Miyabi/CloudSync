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
// Pure policy shared with tests; no Windows or registry calls here.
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
    if(e.exact_rule||e.conflict||!e.permitted_reason)return {SearchReadiness::scope_excluded,false};
    if(!e.permit_repair)return {SearchReadiness::scope_missing_manual,false};
    return {SearchReadiness::query_unavailable,true};
}
struct SearchScopeTicket {
    std::wstring root, id;
    std::vector<uint8_t> context;
};
extern "C" int32_t cs_shell_search_scope_capture(const wchar_t*,SearchScopeTicket*) noexcept;
extern "C" SearchReadiness cs_shell_search_scope_maintain(const SearchScopeTicket*,bool) noexcept;
