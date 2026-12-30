#pragma once
// Shared visible-button and event-handler admission. A queued old invocation
// cannot bypass the disabled control while a storage test is still owned.
namespace wizard_close_gate {
enum class CancelAction { Refuse, Close, StopConnection };
constexpr bool skip_allowed(bool active,bool testing,bool connecting,bool connected) noexcept {
    return active&&!testing&&!connecting&&!connected;
}
constexpr CancelAction cancel_action(bool active,bool testing,bool connecting,bool connected,bool stopping,bool stop_available) noexcept {
    if(!active||testing||connected)return CancelAction::Refuse;
    if(!connecting)return CancelAction::Close;
    return !stopping&&stop_available?CancelAction::StopConnection:CancelAction::Refuse;
}
constexpr bool cancel_test_allowed(bool active,bool testing,bool connecting,bool connected) noexcept {
    return active&&testing&&!connecting&&!connected;
}
// Neutral cancellation is justified only by an explicit owned stop,
// complete natural exit evidence and no observed startup diagnostic.
constexpr bool confirmed_cancel_stop(bool wizard_requested,bool stop_pending,bool drained,bool exit_zero,bool ordinary_no_restart,bool diagnostics_clear) noexcept {
    return wizard_requested&&stop_pending&&drained&&exit_zero&&ordinary_no_restart&&diagnostics_clear;
}
}