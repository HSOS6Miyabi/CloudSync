#pragma once
namespace cloudsync::wps_deletion_intent {
// The toggle's false state is ambiguous for an untouched mixed policy. A
// genuine user action is different from rendering the initial false state.
[[nodiscard]] constexpr bool edited_after_toggle(bool supported,bool mixed,bool saved_both,bool now) noexcept{
    return supported&&(mixed||now!=saved_both);
}
[[nodiscard]] constexpr bool explicit_off_available(bool supported,bool mixed,bool edited,bool toggle_on) noexcept{
    return supported&&mixed&&!edited&&!toggle_on;
}
}
