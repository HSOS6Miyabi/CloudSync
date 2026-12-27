#pragma once
#include <cmath>
namespace wizard_footer_layout {
// Below this width the review value must retain the full reading width.
// Invalid/unmeasured widths use the same conservative stacked presentation.
inline bool stack_review_row(double available) noexcept {
    return !std::isfinite(available)||available<360;
}
struct arrangement {
    bool separate_rows=false,left_vertical=false,right_vertical=false;
    constexpr bool operator==(arrangement const&) const=default;
};
// Consume measured intrinsic widths (including each group's own spacing).
// A narrow window first gets one row per group; only a group that itself
// cannot fit becomes vertical. The original button order is not changed.
inline arrangement choose(double available,double left,double right,double between=8) noexcept {
    if(!std::isfinite(available)||!std::isfinite(left)||!std::isfinite(right)||!std::isfinite(between)||
       available<=0||left<0||right<0||between<0)return {true,true,true};
    if(left+between+right<=available)return {};
    return {true,left>available,right>available};
}
}
