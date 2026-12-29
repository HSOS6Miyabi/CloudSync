#pragma once
#include <algorithm>
namespace settings_window_layout {
// Keep the ordinary settings floors, but never request a larger minimum
// than the intended initial dimensions of chooser/recovery windows.
constexpr int minimum_width_dip(int requested) noexcept {return requested < 700 ? requested : 700;}
constexpr int minimum_height_dip(int requested) noexcept {return requested < 480 ? requested : 480;}
// Compact single-column windows (Workspace Chooser & Pending Recovery) can
// shrink gracefully down to 460x420 DIP without clipping content.
constexpr int compact_minimum_width_dip(int requested) noexcept {return requested < 460 ? requested : 460;}
constexpr int compact_minimum_height_dip(int requested) noexcept {return requested < 420 ? requested : 420;}
// Exactly the existing WPS setup caps, recomputed for each actual root size.
constexpr double wps_dialog_max_width(double root_width) noexcept {
    return std::min(820.0,std::max(380.0,root_width-40.0));
}
constexpr double wps_setup_scroll_max_height(double root_height) noexcept {
    return std::max(170.0,std::min(500.0,root_height-300.0));
}
}
