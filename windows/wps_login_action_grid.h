#pragma once
#include "wps_login_footer_layout.h"
#include <winrt/Windows.Foundation.Collections.h>
#include <winrt/Microsoft.UI.Xaml.h>
#include <winrt/Microsoft.UI.Xaml.Controls.h>
namespace wps_login_layout_detail {
using namespace winrt::Microsoft::UI::Xaml;
using namespace winrt::Microsoft::UI::Xaml::Controls;
inline void apply(Grid const& grid, Button const& use, Button const& cancel, bool stacked) {
    grid.RowSpacing(stacked ? 8 : 0);
    Grid::SetColumnSpan(use, stacked ? 2 : 1);
    Grid::SetColumnSpan(cancel, stacked ? 2 : 1);
    Grid::SetColumn(cancel, stacked ? 0 : 1);
    Grid::SetRow(cancel, stacked ? 1 : 0);
}
}
inline winrt::Microsoft::UI::Xaml::Controls::Grid make_responsive_two_action_grid(
    winrt::Microsoft::UI::Xaml::Controls::Button const& use,
    winrt::Microsoft::UI::Xaml::Controls::Button const& cancel) {
    using namespace winrt::Microsoft::UI::Xaml;
    using namespace winrt::Microsoft::UI::Xaml::Controls;
    Grid grid; grid.ColumnSpacing(8);
    for(int i=0;i<2;++i) {
        ColumnDefinition col;col.Width({1,GridUnitType::Star});grid.ColumnDefinitions().Append(col);
        RowDefinition row;row.Height({1,GridUnitType::Auto});grid.RowDefinitions().Append(row);
    }
    use.HorizontalAlignment(HorizontalAlignment::Stretch);
    cancel.HorizontalAlignment(HorizontalAlignment::Stretch);
    grid.Children().Append(use);grid.Children().Append(cancel);
    wps_login_layout_detail::apply(grid,use,cancel,true);
    grid.SizeChanged([](auto const& sender, SizeChangedEventArgs const& e) {
        Grid g=sender.template as<Grid>();auto children=g.Children();
        if(children.Size()!=2)return;
        auto first=children.GetAt(0).try_as<Button>(),second=children.GetAt(1).try_as<Button>();
        if(!first||!second)return;
        const bool stacked=wps_login_footer_stacked(e.NewSize().Width);
        if((Grid::GetRow(second)==1)!=stacked)wps_login_layout_detail::apply(g,first,second,stacked);
    });
    return grid;
}
inline winrt::Microsoft::UI::Xaml::Controls::Grid make_wps_login_action_grid(
    winrt::Microsoft::UI::Xaml::Controls::Button const& use,
    winrt::Microsoft::UI::Xaml::Controls::Button const& cancel) {
    return make_responsive_two_action_grid(use,cancel);
}
