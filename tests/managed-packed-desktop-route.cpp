#include "../windows/managed_packed_desktop_route.h"
#include <cassert>
#ifdef NDEBUG
#error Explicit assertion-enabled fixture required
#endif
int main(){
    using namespace managed_packed_desktop_route;
    assert(classify(RecordPresence::absent,false)==Route::ordinary);
    assert(classify(RecordPresence::absent,true)==Route::existing_managed_v1);
    assert(classify(RecordPresence::present,false)==Route::marker2_requires_owner);
    assert(classify(RecordPresence::present,true)==Route::incompatible);
    assert(!ordinary_permitted(RecordPresence::uncertain,false));
    VerifiedStatusFacts facts{true,true,true,true,true,true,true};
    assert(status(facts,L"wake_queued")==Status::queued);
    assert(status(facts,L"paused")==Status::paused);
    assert(status(facts,L"stopped")==Status::stopped);
    assert(status(facts,L"held_retained_attempt")==Status::retained);
    assert(status(facts,L"terminal_receipt_requires_current_readback")==Status::terminal_review);
    assert(!may_claim_synchronized(Status::terminal_review));
    assert(!production_control_grant(Status::paused));
    facts.sameCurrentBinding=false;assert(status(facts,L"paused")==Status::unavailable);
    facts.sameCurrentBinding=true;facts.authenticatedNaturalChild=false;assert(status(facts,L"wake_queued")==Status::unavailable);
    VerifiedDesktopOwnerFacts ownerFacts{true,true,true,true,true};
    assert(classify_desktop_phase(ownerFacts,L"running")==DesktopPhase::running);
    assert(classify_desktop_phase(ownerFacts,L"paused")==DesktopPhase::paused);
    assert(classify_desktop_phase(ownerFacts,L"stopped")==DesktopPhase::stopped);
    assert(!implicit_restart_permitted(DesktopPhase::stopped));
    ownerFacts.separateControlBoundary=false;
    assert(classify_desktop_phase(ownerFacts,L"running")==DesktopPhase::unavailable);
    return 0;
}
