#pragma once
#include <chrono>

// Pure policy only. No process/pipe operations, no business success inference.
// The caller must use a monotonic time from first observed child exit, preserve
// the existing read budget, and distinguish true broken-pipe EOF from errors.
enum class AgentPipeObservation { Buffered, EmptyOpen, ConfirmedEof, ReadError };
enum class AgentDrainDecision { Await, Drained, Uncertain };
constexpr auto agent_drain_limit = std::chrono::seconds(2);
constexpr AgentDrainDecision decide_agent_exit_drain(
    bool child_exited, AgentPipeObservation pipe,
    std::chrono::milliseconds elapsed_after_exit,
    bool incomplete_record, bool callback_failed) {
    if (!child_exited) return AgentDrainDecision::Await;
    if (pipe == AgentPipeObservation::ReadError) return AgentDrainDecision::Uncertain;
    if (pipe == AgentPipeObservation::ConfirmedEof)
        return incomplete_record || callback_failed
            ? AgentDrainDecision::Uncertain : AgentDrainDecision::Drained;
    if (elapsed_after_exit >= agent_drain_limit)
        return AgentDrainDecision::Uncertain;
    return AgentDrainDecision::Await;
}
