#pragma once
namespace settings_window_layout {
// Keep the ordinary settings floors, but never request a larger minimum
// than the intended initial dimensions of chooser/recovery windows.
constexpr int minimum_width_dip(int requested) noexcept {return requested < 700 ? requested : 700;}
constexpr int minimum_height_dip(int requested) noexcept {return requested < 480 ? requested : 480;}
}
