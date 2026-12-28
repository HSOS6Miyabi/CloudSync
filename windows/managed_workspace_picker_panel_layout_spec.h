#pragma once
// Pure layout breakpoints in effective pixels, independent of GUI/transport.
// Host supplies measured viewport and effective system text scale. Unknown
// measurements take conservative single-column scrollable layout.
#include <cmath>
#include <cstdint>
namespace managed_workspace_picker::panel::layout {
struct LayoutSpec{std::uint32_t footerColumns{1};bool wholeScroll{true},rowActionBelow{true};double horizontalPadding{12};};
inline LayoutSpec layout_spec(double width,double height,double textScale)noexcept{
    if(!std::isfinite(width)||!std::isfinite(height)||!std::isfinite(textScale)||width<=0||height<=0||textScale<1||textScale>4)return {};
    auto effective=width/textScale,vertical=height/textScale;
    LayoutSpec spec;spec.footerColumns=effective>=600?3:effective>=360?2:1;
    spec.wholeScroll=effective<520||vertical<550||textScale>=1.5;
    spec.rowActionBelow=effective<520;
    spec.horizontalPadding=effective<520?12:20;
    return spec;
}
}
