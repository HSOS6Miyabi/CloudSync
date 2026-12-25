#pragma once
// Arranged action area in DIPs (after padding and spinner).
constexpr bool wps_login_footer_stacked(double width) noexcept {
    return !(width >= 440.0);
}