#pragma once
namespace first_wizard_retry_hold {
// Hold only an incomplete first WPS or first Native Files-On-Demand wizard.
constexpr bool arm(bool completed,bool child_already_running,bool wps,bool native_on_demand) noexcept {
    return !completed&&!child_already_running&&(wps||native_on_demand);
}
constexpr bool release(bool held,bool matching_child,bool completion_saved,bool completion_flushed) noexcept {
    return held&&matching_child&&completion_saved&&completion_flushed;
}
static_assert(arm(false,false,true,false));
static_assert(arm(false,false,false,true));
static_assert(!arm(false,false,false,false)); // Direct, Restic and ordinary Native unchanged.
static_assert(!arm(true,false,true,false));
static_assert(!arm(false,true,true,false));
static_assert(!release(true,true,true,false)); // Failed persistence keeps the hold.
static_assert(!release(true,true,false,true));
static_assert(!release(true,false,true,true)); // Old/stale child cannot release it.
static_assert(!release(false,true,true,true));
static_assert(release(true,true,true,true));
}
