#include "../windows/settings_window_layout.h"
#include "../windows/wps_login_footer_layout.h"
#include <iostream>
using namespace settings_window_layout;
static_assert(minimum_width_dip(940)==700 && minimum_height_dip(740)==480);
static_assert(minimum_width_dip(700)==700 && minimum_height_dip(540)==480);
static_assert(minimum_width_dip(620)==620 && minimum_height_dip(560)==480);
static_assert(minimum_width_dip(580)==580 && minimum_height_dip(460)==460);
// 700-DIP settings minus 180 navigation, 48 page padding, 46 card
// padding/border leaves at most 426 DIP before window chrome/scrollbar.
static_assert(wps_login_footer_stacked(700-180-48-46));
static_assert(wps_login_footer_stacked(439.999));
static_assert(!wps_login_footer_stacked(440));
static_assert(!wps_login_footer_stacked(940-222-48-46));
int main(){std::cout << "SETTINGS_WINDOW_LAYOUT_PASS 8\n";}
