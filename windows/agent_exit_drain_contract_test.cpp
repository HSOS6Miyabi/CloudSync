#include "agent_exit_drain_contract.h"
#include <cstdlib>
using namespace std::chrono_literals;
static void require(bool ok) { if (!ok) std::abort(); }
int main() {
    using P = AgentPipeObservation;
    using D = AgentDrainDecision;
    require(decide_agent_exit_drain(false,P::Buffered,0ms,false,false)==D::Await);
    require(decide_agent_exit_drain(true,P::Buffered,0ms,false,false)==D::Await);
    require(decide_agent_exit_drain(true,P::EmptyOpen,250ms,false,false)==D::Await);
    require(decide_agent_exit_drain(true,P::Buffered,1999ms,false,false)==D::Await);
    require(decide_agent_exit_drain(true,P::EmptyOpen,2000ms,false,false)==D::Uncertain);
    require(decide_agent_exit_drain(true,P::Buffered,2000ms,false,false)==D::Uncertain);
    require(decide_agent_exit_drain(true,P::ReadError,0ms,false,false)==D::Uncertain);
    require(decide_agent_exit_drain(true,P::ConfirmedEof,250ms,false,false)==D::Drained);
    require(decide_agent_exit_drain(true,P::ConfirmedEof,2000ms,false,false)==D::Drained);
    require(decide_agent_exit_drain(true,P::ConfirmedEof,250ms,true,false)==D::Uncertain);
    require(decide_agent_exit_drain(true,P::ConfirmedEof,250ms,false,true)==D::Uncertain);
    require(decide_agent_exit_drain(true,P::ConfirmedEof,250ms,true,true)==D::Uncertain);
}
