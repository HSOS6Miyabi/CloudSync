#include "search_scope_readiness.h"

// Standalone pure policy regression; no registration, Search service, COM,
// filesystem, or user data is touched. Preserve the former inline policy
// through all possible observation combinations, including contradictions.
static SearchReadinessDecision previous(SearchReadinessEvidence e) {
    using R=SearchReadiness;
    if(!e.exact_root)return {R::root_unqualified,false};
    if(e.no_content_index)return {R::not_content_indexed,false};
    switch(e.service){
        case SearchServiceState::disabled:return {R::service_disabled,false};
        case SearchServiceState::missing:return {R::service_missing,false};
        case SearchServiceState::deferred:return {R::deferred_service,false};
        case SearchServiceState::unavailable:return {R::service_unavailable,false};
        case SearchServiceState::running:break;
    }
    if(!e.scope_query_ok)return {R::query_unavailable,false};
    if(e.included)return {R::scope_included,false};
    if(!e.marker_absent)return {R::receipt_ambiguous,false};
    if(e.exact_rule||e.conflict||!e.permitted_reason)return {R::scope_excluded,false};
    if(!e.permit_repair)return {R::scope_missing_manual,false};
    return {R::query_unavailable,true};
}
int main() {
    for(unsigned service=0;service<5;++service){
        for(unsigned mask=0;mask<512;++mask){
            const auto bit=[mask](unsigned n){return (mask&(1u<<n))!=0;};
            SearchReadinessEvidence e;
            e.exact_root=bit(0);e.no_content_index=bit(1);
            e.service=static_cast<SearchServiceState>(service);
            e.scope_query_ok=bit(2);e.included=bit(3);e.marker_absent=bit(4);
            e.exact_rule=bit(5);e.conflict=bit(6);e.permitted_reason=bit(7);
            e.permit_repair=bit(8);
            const auto want=previous(e),got=classify_search_readiness(e);
            if(got.state!=want.state||got.enroll!=want.enroll)return 1;
            if(got.enroll&&(!e.exact_root||e.no_content_index||
                e.service!=SearchServiceState::running||!e.scope_query_ok||
                e.included||!e.marker_absent||e.exact_rule||e.conflict||
                !e.permitted_reason||!e.permit_repair))return 2;
        }
    }
    // Enum wire values remain unchanged. Table pins the previous connection
    // behavior: block repair after inclusion/ambiguous boundary and schedule
    // transient errors at 30s, others at the normal 300s.
    constexpr bool blocked[]={true,false,false,false,false,true,true,true,true,false,true};
    constexpr uint64_t retry[]={300000,30000,300000,300000,30000,300000,300000,300000,300000,30000,300000};
    for(int i=0;i<11;++i){
        const auto state=static_cast<SearchReadiness>(i);
        if(search_readiness_blocks_repair(state)!=blocked[i])return 3;
        if(search_readiness_retry_ms(state)!=retry[i])return 4;
    }
    return 0;
}
